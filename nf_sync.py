#!/usr/bin/env python3
"""Sync nfcapd netflow files to a remote site, anonymized and split by direction.

Each new nfcapd file found under a router's source directory is split into
four files by flow direction, relative to the internal address space from
the config.  The internal side of each direction is anonymized with nfanon
(CryptoPAn), and the results are rsynced to the destination into
per-router, per-direction directories:

    <router>_ingress/    dst internal, src external    (dst anonymized)
    <router>_egress/     src internal, dst external    (src anonymized)
    <router>_internal/   both internal                 (both anonymized)
    <router>_external/   neither internal             (not anonymized)

The source directory's substructure (e.g. nfsen's YYYY/MM/DD date dirs) is
preserved inside each per-direction directory.

The remote destination is the record of what has already been synced: each
run lists the nfcapd files it already has (one ssh command) and processes
only input files whose outputs are missing.  There is no local bookkeeping
to drift out of sync, and files lost on the remote are re-sent automatically.
Processed files are staged in a scratch spool directory that is emptied
after a successful rsync.  All site-specific settings (tool paths, routers,
internal IP ranges, anonymization key, local and remote paths) come from a
JSON config file; nothing is hard-coded here.

With --local-only nothing is sent to the remote: every input file is
processed into the spool, which is kept for inspection, and the remote
commands that were skipped are printed.  Unlike a dry run, the files
really are processed; only the remote calls are skipped.

Exit status is non-zero if any file failed to process or rsync failed.
"""

import argparse
import fcntl
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

# A finished nfcapd capture file (nfcapd.YYYYMMDDhhmm[ss]); excludes the
# nfcapd.current file that is still being written.
NFCAPD_NAME = re.compile(r"^nfcapd\.\d+$")

# nfanon -s preserves the source address, -d preserves the destination
# address, so the flags below anonymize only the internal side of each
# direction.  None means no anonymization at all.
ANON_FLAGS = {
    "ingress": ["-s"],
    "egress": ["-d"],
    "internal": [],
    "external": None,
}


def fail(message):
    sys.exit(f"nf_sync: {message}")


def normalize_key(key):
    """Accept a 0x-prefixed (or bare) 64 hex digit key, or a 32 char key.

    These are the two forms nfanon -A understands.
    """
    if key.lower().startswith("0x"):
        hexdigits = key[2:]
        if len(hexdigits) == 64 and all(
                c in "0123456789abcdefABCDEF" for c in hexdigits):
            return "0x" + hexdigits
    elif len(key) == 32:
        return key
    fail("invalid anonymization key: need 64 hex digits (0x... optional) "
         "or a 32 character string")


def load_config(path):
    try:
        with open(path) as f:
            cfg = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        fail(f"cannot read config {path}: {e}")

    required = ["nfdump", "nfanon", "anonymization_key", "ip4ranges",
                "ip6ranges", "routers", "work_dir", "remote"]
    for key in required:
        if key not in cfg:
            fail(f"config {path}: missing '{key}'")

    for tool in ("nfdump", "nfanon"):
        if not os.access(cfg[tool], os.X_OK):
            fail(f"config {path}: {tool} '{cfg[tool]}' is not executable")

    cfg["anonymization_key"] = normalize_key(cfg["anonymization_key"])

    for key in ("ip4ranges", "ip6ranges"):
        for cidr in cfg[key]:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                fail(f"config {path}: invalid IP range '{cidr}'")
    if not cfg["ip4ranges"] and not cfg["ip6ranges"]:
        fail(f"config {path}: ip4ranges and ip6ranges are both empty")

    if not cfg["routers"]:
        fail(f"config {path}: no routers configured")
    names = [router["name"] for router in cfg["routers"]]
    if len(names) != len(set(names)):
        fail(f"config {path}: duplicate router names {names}")
    for router in cfg["routers"]:
        for key in ("name", "source"):
            if key not in router:
                fail(f"config {path}: router entry missing '{key}'")
        if "/" in router["name"] or router["name"] in (".", ".."):
            fail(f"config {path}: invalid router name '{router['name']}'")
        if not os.path.isdir(router["source"]):
            fail(f"config {path}: source directory '{router['source']}' "
                 "does not exist")
    return cfg


def direction_filters(cfg):
    """nfdump filter expressions selecting each direction's flows."""

    def internal(side):
        terms = []
        for key in ("ip4ranges", "ip6ranges"):
            if cfg[key]:
                terms.append(f"{side} ip in [{','.join(cfg[key])}]")
        # IPv4 and IPv6 ranges must go into separate ip in [...] terms:
        # nfdump 1.8.x silently drops one family's entries when both
        # share a single list.
        return "(" + " or ".join(terms) + ")"

    src = internal("src")
    dst = internal("dst")
    return {
        "ingress": f"not {src} and {dst}",
        "egress": f"{src} and not {dst}",
        "internal": f"{src} and {dst}",
        "external": f"not {src} and not {dst}",
    }


def run(cmd):
    """Run a command; print its output and return False if it fails.
    Careful to only print command name in case its arguments have a
    key that shouldn't go to stderr."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as e:
        print(f"nf_sync: cannot run '{cmd[0]}': {e}", file=sys.stderr)
        return False
    if proc.returncode != 0:
        print(f"nf_sync: command failed ({proc.returncode}): "
              f"{cmd[0]}", file=sys.stderr)
        for output in (proc.stdout, proc.stderr):
            if output.strip():
                print(output.rstrip(), file=sys.stderr)
        return False
    return True


def parse_remote(remote):
    """Split an rsync destination like user@host:/dest/path into the ssh
    host and the destination path."""
    host, sep, path = remote.partition(":")
    if not (host and sep and path):
        fail(f"invalid remote '{remote}': expected user@host:/path")
    return host, path.rstrip("/") or "/"


def listing_command(path):
    """The shell command run on the remote to list its nfcapd files."""
    return (f"cd {shlex.quote(path)} || exit 3; "
            "find . -type f -name 'nfcapd.*' -print0")


def remote_listing(host, path):
    """nfcapd file paths (relative to the destination root) already on the
    remote, fetched with a single ssh command."""
    cmd = ["ssh", "-o", "BatchMode=yes", host, listing_command(path)]
    try:
        proc = subprocess.run(cmd, capture_output=True)
    except OSError as e:
        fail(f"cannot run ssh: {e}")
    if proc.returncode == 3:
        # the destination directory does not exist yet; everything is new
        print(f"remote destination {path} does not exist yet")
        return set()
    if proc.returncode != 0:
        print(f"nf_sync: remote listing failed ({proc.returncode}): "
              f"{' '.join(cmd)}", file=sys.stderr)
        for output in (proc.stdout, proc.stderr):
            if output.strip():
                print(output.decode(errors="replace").rstrip(), file=sys.stderr)
        fail("cannot list the remote destination")
    return {line.decode(errors="replace")[2:]  # strip the leading "./"
            for line in proc.stdout.split(b"\x00") if line}


def process_file(cfg, filters, source, dirs, rel):
    """Split one nfcapd file into dirs/<direction>/rel, anonymizing the
    internal side of each direction.  Returns True on success."""
    for direction, filter_expr in filters.items():
        out = dirs[direction] / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        ok = run([cfg["nfdump"], "-q", "-z=lz4", "-r", str(source),
                  "-w", str(out), filter_expr])
        if ok and ANON_FLAGS[direction] is not None:
            ok = run([cfg["nfanon"], "-A", cfg["anonymization_key"],
                      *ANON_FLAGS[direction], "-r", str(out)])
        if not ok:
            for d in dirs.values():
                (d / rel).unlink(missing_ok=True)
            return False
    return True


def new_files(source):
    """nfcapd capture files under source (recursively), as (path relative
    to source, full path) pairs."""
    files = []
    for root, dirnames, names in os.walk(source):
        dirnames.sort()
        for name in sorted(names):
            if NFCAPD_NAME.match(name):
                files.append((Path(os.path.relpath(root, source)) / name,
                              Path(root) / name))
    return files


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("config", help="path to the JSON configuration file")
    parser.add_argument("--local-only", action="store_true",
                        help="fully process every input file into the "
                             "spool without contacting the remote: "
                             "nothing is sent and the spool is kept for "
                             "inspection; the skipped remote commands "
                             "are printed")
    args = parser.parse_args()

    cfg = load_config(args.config)
    filters = direction_filters(cfg)
    work = Path(cfg["work_dir"])
    spool = work / "spool"

    # one instance at a time; the lock is held until the process exits
    work.mkdir(parents=True, exist_ok=True)
    lock = open(work / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fail("another instance is already running")

    # the remote is the record of what has already been synced
    host, path = parse_remote(cfg["remote"])
    if args.local_only:
        print(f'local-only: skipping remote listing (ssh -o BatchMode=yes '
              f'{host} "{listing_command(path)}")')
        remote_files = set()
    else:
        remote_files = remote_listing(host, path)

    # the spool is scratch space: leftovers from a failed run are
    # meaningless, because "done" is decided by the remote listing
    shutil.rmtree(spool, ignore_errors=True)

    processed = 0
    failures = 0
    for router in cfg["routers"]:
        dirs = {d: spool / f"{router['name']}_{d}" for d in filters}
        pending = []
        for rel, source in new_files(router["source"]):
            # an input is done when all four direction outputs exist
            # on the remote
            if any(f"{router['name']}_{d}/{rel.as_posix()}" not in remote_files
                   for d in filters):
                pending.append((rel, source))
        if not pending:
            print(f"{router['name']}: no new files")
            continue
        for rel, source in pending:
            print(f"{router['name']}: processing {rel.as_posix()}")
            if process_file(cfg, filters, source, dirs, rel):
                processed += 1
            else:
                failures += 1

    if processed == 0:
        print(f"Files processed: 0, failed: {failures}")
        sys.exit(1 if failures else 0)

    # -a copies recursively preserving times; --chmod makes the files
    # read-only on the destination, like the old version's chmod 0444.
    # Never add --delete: the spool holds only the current run's
    # files, so deleting receiver-side would wipe the whole archive.
    cmd = ["rsync", "-a", "--chmod=Fugo+r,Fugo-wx",
           f"{spool}/", cfg["remote"]]
    if args.local_only:
        print(f"local-only: skipping rsync (would run: {' '.join(cmd)})")
        print(f"local-only: {processed} processed file(s) left in {spool}; "
              "every run reprocesses all input files in this mode")
    else:
        print(f"rsync: {spool}/ -> {cfg['remote']}")
        if not run(cmd):
            fail("rsync failed; will retry next run")
        shutil.rmtree(spool)

    print(f"Files processed: {processed}, failed: {failures}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
