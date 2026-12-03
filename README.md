# nf-sync

Tools for syncing netflow dumps with in-flight anonymization.


Note: this project references nfdump (the 1.8.x branch in particular) as a submodule. Either clone with `--recurse-submodules` or call `git submodule update --init` after cloning if you forgot. Also make sure to build nfdump (see instructions in `./nfdump`) before running.


## Usage

`nf_sync.py` is the main entrypoint. Run it periodically (e.g. from cron), pointing it at a JSON config file:

    ./nf_sync.py nf_sync.json

Each run it scans each router's local source directory for `nfcapd.*` capture files whose outputs are not yet on the remote destination, splits each one by flow direction, anonymizes the internal side of each direction with `nfanon`, and rsyncs the results to the remote destination:

    <remote>/<router>_ingress/    dst internal, src external    (dst anonymized)
    <remote>/<router>_egress/     src internal, dst external    (src anonymized)
    <remote>/<router>_internal/   both internal                 (both anonymized)
    <remote>/<router>_external/   neither internal              (not anonymized)

The source directory's substructure (e.g. nfsen's `YYYY/MM/DD` date directories) is preserved inside each per-direction directory.

Which internal addresses get anonymized is defined by the `ip4ranges`/`ip6ranges` config entries. All site-specific information (anonymization key, IP ranges, routers, local and remote paths) lives in the config file; see `example_config.json` for a template with placeholder values — in particular, replace `anonymization_key` with the real 32-byte CryptoPAn key (64 hex digits, `0x`-prefixed or not) before use. The remote destination is an ssh-style rsync target (`user@host:/path`): besides the rsync transfer, the script makes one ssh call per run to list the files already on the remote, so it needs the same ssh access.

Which files are new is determined by the destination itself: each run lists the `nfcapd.*` files already on the remote and processes only inputs whose four direction outputs are missing. There is no local state to drift out of sync, and files lost on the remote are automatically re-sent. Processed files are staged in `work_dir/spool`, which is emptied after a successful rsync; `work_dir/lock` ensures only one instance runs at a time. Running with `--local-only` does the full processing but never contacts the remote: every input file is split and anonymized into the spool, which is kept so you can inspect the results (e.g. with `nfdump -r`), while the listing and rsync that would have run are printed instead. This is *not* a dry run — all the processing work really happens, nothing is sent — and every run reprocesses all input files in that mode.

Output files are LZ4-compressed nfcapd files readable with the standard nfdump tools (1.8.x).


## AI Used

GLM-5.3 through OpenCode 2.4.*
