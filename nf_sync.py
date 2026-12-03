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

Which files are new is remembered in a small state directory; processed
files are staged in a spool directory and deleted after a successful rsync,
so nothing accumulates locally.  All site-specific settings (tool paths,
routers, internal IP ranges, anonymization key, local and remote paths) come
from a JSON config file; nothing is hard-coded here.

Exit status is non-zero if any file failed to process or rsync failed.
"""

import argparse
import fcntl
import ipaddress
import json
import os
import re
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

DEFAULT_RSYNC_ARGS = ["-a", "--chmod=Fugo+r,Fugo-wx"]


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
    """Load and double check the config json file"""
    try:
        with open(path) as f:
            cfg = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        fail(f"cannot read config {path}: {e}")

    required = ["nfdump", "nfanon", "anonymization_key", "ip4ranges",
                "ip6ranges", "routers", "spool_dir", "state_dir"]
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
    """Run a command; print its output and return False if it fails."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as e:
        print(f"nf_sync: cannot run '{cmd[0]}': {e}", file=sys.stderr)
        return False
    if proc.returncode != 0:
        print(f"nf_sync: command failed ({proc.returncode}): "
              f"{' '.join(cmd)}", file=sys.stderr)
        for output in (proc.stdout, proc.stderr):
            if output.strip():
                print(output.rstrip(), file=sys.stderr)
        return False
    return True


def process_file(cfg, filters, source, dirs, rel):
    """Split one nfcapd file into dirs/<direction>/rel, anonymizing the
    internal side of each direction.  Returns True on success."""
    for direction, filter_expr in filters.items():

        # Make sure the (local) output directory exists
        out = dirs[direction] / rel
        out.parent.mkdir(parents=True, exist_ok=True)

        # Run nfdump to extract direction-specific file
        ok = run([cfg["nfdump"], "-q", "-z=lz4", "-r", str(source),
                  "-w", str(out), filter_expr])

        # Run nfanon to anonymize direction-specific file in-place
        if ok and ANON_FLAGS[direction] is not None:
            ok = run([cfg["nfanon"], "-A", cfg["anonymization_key"],
                      *ANON_FLAGS[direction], "-r", str(out)])
        if not ok:
            for d in dirs.values():
                (d / rel).unlink(missing_ok=True)
            return False
    return True


def new_files(source, done):
    """nfcapd files under source (recursively) not yet processed, as
    (path relative to source, full path) pairs."""
    files = []
    for root, dirnames, names in os.walk(source):
        dirnames.sort()
        for name in sorted(names):
            if NFCAPD_NAME.match(name):
                rel = Path(os.path.relpath(root, source)) / name
                if rel.as_posix() not in done:
                    files.append((rel, Path(root) / name))
    return files


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("config", help="path to the JSON configuration file")
    args = parser.parse_args()

    cfg = load_config(args.config)
    filters = direction_filters(cfg)
    spool = Path(cfg["spool_dir"])
    state = Path(cfg["state_dir"])
    state.mkdir(parents=True, exist_ok=True)

    # one instance at a time; the lock is held until the process exits
    lock = open(state / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fail("another instance is already running")

    done_groups = []  # (state file, successfully processed names) per router
    failures = 0
    for router in cfg["routers"]:
        state_file = state / f"{router['name']}.processed"
        done = set()
        try:
            done = set(state_file.read_text().splitlines())
        except FileNotFoundError:
            pass
        pending = new_files(router["source"], done)
        if not pending:
            print(f"{router['name']}: no new files")
            continue

        dirs = {d: spool / f"{router['name']}_{d}" for d in filters}

        names = []
        for rel, source in pending:
            print(f"{router['name']}: processing {rel.as_posix()}")
            if process_file(cfg, filters, source, dirs, rel):
                names.append(rel.as_posix())
            else:
                failures += 1
        done_groups.append((state_file, names))

    total = sum(len(names) for _, names in done_groups)

    if total == 0 and not any(p.is_file() for p in spool.rglob("*")):
        print(f"Files processed: 0, failed: {failures}")
        sys.exit(1 if failures else 0)

    if not cfg.get("remote"):
        print(f"no remote configured; {total} processed file(s) left in "
              f"{spool}, nothing marked as done")
    else:
        print(f"rsync: {spool}/ -> {cfg['remote']}")
        cmd = ["rsync", *cfg.get("rsync_args", DEFAULT_RSYNC_ARGS),
               f"{spool}/", cfg["remote"]]
        if not run(cmd):
            fail("rsync failed; processed files kept in spool for retry, "
                 "nothing marked as done")
        for state_file, names in done_groups:
            with open(state_file, "a") as f:
                for name in names:
                    f.write(f"{name}\n")
        shutil.rmtree(spool)

    print(f"Files processed: {total}, failed: {failures}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
