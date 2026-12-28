# btrfs-scrub-verdict

One reader of btrfs scrub records. It answers *what happened*, per device: did the last scrub finish, when did it
really start and end, what did it find, and does the record belong to the disk that is in the slot now. What to do
about it is left to the program that asks.

## Why not `btrfs scrub status`?

- It hides a resumed scrub's original start. btrfs-progs keeps it only in its state file, which this reader parses.
- A scrub record is tied to a device number, not to a disk. After `btrfs replace` the old disk's clean scrub would
  vouch for the new one. The reader remembers which disk it saw and refuses that.
- Missing or unreadable data comes back as `Unknown` with a reason, never as zero, "clean" or "never scrubbed".

A resumed scrub counts as one complete pass only when it finished within 72 hours of its original start.

## Use

```bash
cargo build --release --locked
sudo install -m 0755 target/release/btrfs-scrub-verdict /usr/local/bin/

sudo btrfs-scrub-verdict --observe /mnt/pool && sudo btrfs scrub start -B /mnt/pool
sudo btrfs-scrub-verdict /mnt/pool
```

The last command prints JSON. The first scrub ever run on a filesystem cannot be attributed, because no record existed
to observe before it; the second one can. `systemd/` holds a service and an hourly timer that make the observations
for every mounted multi-device btrfs filesystem.

Exit status: 0 means JSON was printed (read the fields: an outcome can still be `Unknown`), 2 is a usage error, and 3
means no verdict could be formed.

## As a library

```toml
btrfs-scrub-verdict = { git = "https://github.com/TheBoscoClub/btrfs-scrub-verdict", rev = "<commit>" }
```

- `read_verdict(mount)` reads a mounted filesystem. It needs root.
- `parse_state_file(text, fsid)`, `judge_outcome(..)` and `collect::build_verdict(&Inputs)` are pure. They also work
  for a filesystem that is not mounted, given its UUID.

Every enum is `#[non_exhaustive]`. The JSON carries `schema_version`, which changes only for an incompatible change.

## Rebuild records (optional)

Some machines keep a record saying that an array ran with a member missing and still owes a scrub.
`/etc/btrfs-scrub-verdict.conf` tells the reader where:

```ini
legacy_dir  = /var/lib/example-records
record_root = /run/example-records
helper      = /usr/local/sbin/example-record-helper
```

`rebuild_pending` is then `true` or `false`. Without the file it is `null`: the question was not asked. A file that
exists but cannot be used reads `true`, with a warning on stderr. The layout and the helper's protocol are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#rebuild-records).

## Requirements

Linux with btrfs, udev, and Rust 1.99 or later to build. Checked against the state file written by btrfs-progs 7.1.

## Development

```bash
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo deny check
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and [CHANGELOG.md](CHANGELOG.md) for changes.

## License

[MIT](LICENSE)
