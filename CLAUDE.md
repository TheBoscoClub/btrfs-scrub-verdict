# btrfs-scrub-verdict

One shared reader of btrfs scrub records. Public repository, MIT.

- **Facts only.** No freshness window, alert level or remediation: each consumer decides what a verdict means.
- **Unknown is explicit.** Never turn missing or unreadable data into 0, "clean" or "never scrubbed".
- **Fail closed** in attribution and `rebuild_pending`. "Not configured" is `null`, never `false`.
- **Generic only.** No real UUIDs, serials, host names, paths or private tracker ids in code, tests, docs or commits. The
  pre-commit guard reads the real values from the gitignored `.claude/local-scrub-map.txt`.
- `unsafe` lives in `src/ioctl.rs` alone. Never pass a refused group id to `kill_process_group` in a test.
- The JSON contract is pinned by `tests/fixtures/golden/`. An incompatible change bumps `SCHEMA_VERSION`.
- The version lives in `Cargo.toml` only.
- Mutation testing runs in CI.
- `BSV_RECORD_HELPER=<path> cargo test` also checks a real record helper against the reader's protocol.

Design: `docs/ARCHITECTURE.md`.
