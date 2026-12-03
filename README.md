# nf-sync
Tools for syncing netflow dumps with in-flight anonymization.


Note: this project references nfdump (the 1.8.x branch in particular) as a submodule. Either clone with `--recurse-submodules` or call `git submodule update --init` after cloning if you forgot. Also make sure to build nfdump (see instructions in `./nfdump`) before running.


## Usage

`nf_sync.py` is the current tool (the `OLD_VERSION/` perl scripts are its predecessor). Run it periodically (e.g. from cron), pointing it at a JSON config file:

    ./nf_sync.py nf_sync.json

Each run it scans each router's local source directory for new (not yet processed) `nfcapd.*` capture files, splits each one by flow direction, anonymizes the internal side of each direction with `nfanon`, and rsyncs the results to the remote destination:

    <remote>/<router>_ingress/    dst internal, src external    (dst anonymized)
    <remote>/<router>_egress/     src internal, dst external    (src anonymized)
    <remote>/<router>_internal/   both internal                 (both anonymized)
    <remote>/<router>_external/   neither internal              (not anonymized)

The source directory's substructure (e.g. nfsen's `YYYY/MM/DD` date directories) is preserved inside each per-direction directory.

Which internal addresses get anonymized is defined by the `ip4ranges`/`ip6ranges` config entries. All site-specific information (anonymization key, IP ranges, routers, local and remote paths) lives in the config file; see `nf_sync.example.json` for a template with placeholder values — in particular, replace `anonymization_key` with the real 32-byte CryptoPAn key (64 hex digits, `0x`-prefixed or not) before use. The remote destination is any rsync target (e.g. `user@host:/path/`), reached via your normal ssh configuration.

Processed files are staged in `spool_dir` and removed after a successful rsync; `state_dir` remembers which input files have already been synced, and doubles as the location of the run lock (only one instance runs at a time). If `remote` is null, the script just processes everything into the spool without rsyncing or marking anything as done, which is handy for testing.

Output files are LZ4-compressed nfcapd files readable with the standard nfdump tools (1.8.x).
