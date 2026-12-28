# Architecture

The reader reports facts and leaves judgment to its consumers. Its one shared definition is the 72-hour rule for a
resumed scrub, because every consumer needs the same answer.

## Layers

| Module | Job | I/O |
| --- | --- | --- |
| `state` | parse the btrfs-progs state file | none |
| `judge` | map flags to outcomes; finish time; the 72-hour rule | none |
| `attribution`, `replace` | decide which disk a record belongs to | none |
| `collect` | `build_verdict` assembles a verdict; `read_verdict` gathers its inputs | `read_verdict` only |
| `identity` | derive a disk's hardware identity from udev and sysfs | reads |
| `ledger` | remember which disk was seen when | its own file |
| `ioctl` | the kernel calls, and the crate's only `unsafe` code | kernel |
| `cli` | the command line | stdout, stderr |

## Where the facts come from

**The state file**, `/var/lib/btrfs/scrub.status.<uuid>`, is authoritative. Line numbers below are btrfs-progs 7.1,
`cmds/scrub.c`.

- btrfs-progs writes it whole and renames it into place (917-925), so a reader sees the old file or the new one.
- On resume, `t_resumed` becomes the start of the new segment, `t_start` keeps the original start, and `duration` is
  summed (822-825). `btrfs scrub status` prints only `t_resumed` (324).
- A device that a resume skipped keeps its old record.

**The kernel** says whether a scrub is running: `BTRFS_IOC_SCRUB_PROGRESS` succeeds for a device only while it is being
scrubbed. The device list comes from `BTRFS_IOC_FS_INFO` and `BTRFS_IOC_DEV_INFO`.

## Outcomes

`canceled:1` also sets `finished:1`, so it is tested first.

| State file | Running? | Outcome | `btrfs scrub status` says |
| --- | --- | --- | --- |
| `canceled:1` | no | `Canceled` | aborted |
| `finished:1`, `canceled:0` | no | `Finished` | finished |
| both 0 | yes | `Running` | running |
| both 0 | no | `Interrupted` | interrupted |
| any flag set | yes | `Running` | a new scrub that has not written its file yet |
| no line for the device | no | `NeverRun` | |

`Canceled` also covers a scrub stopped by an error such as a removed device; the file does not tell them apart.
A missing, unreadable, malformed or impossible record is `Unknown` with a reason. `NeverRun` needs a valid file.

## Finish time and complete pass

A scrub that was never resumed ended at `t_start + duration`, exactly. For a resumed one the file does not say, so the
reader uses the file's modification time. That is never earlier than the real end, so it can only make a pass look less
complete.

`complete_pass` is true when the outcome is `Finished`, the scrub was never resumed or finished within 72 hours of its
original start, and the record is attributed to the disk in the slot now. Errors do not affect it.

## Attribution

A record names a device number. `btrfs replace` puts another disk behind that number and swaps the two disks' device
UUIDs, and removing then adding a device can reuse it. Nothing btrfs reports tells the disks apart afterwards.

So the reader keeps a ledger, `/var/lib/btrfs-scrub-verdict/<uuid>.ledger`. Each line holds a device's hardware identity,
its btrfs device UUID, and the `t_start` the state file showed at that moment. A record `T` is `Attributed` only when all
of these hold:

1. **Before.** A line shows this disk with a readable state file whose `t_start` was not `T`.
2. **Seen.** A later line shows the same disk with `T`, and it is the first line for this device to carry `T`.
3. **Unbroken.** No line between or after them shows another disk, and the same disk is there now.
4. **No later replace.** The kernel's `DEV_REPLACE` item shows no replace that stopped at or after the scrub's start.

Rules 1 to 3 use the order and content of the ledger, never a clock. Rule 4 compares times and is only a backstop for a
lost ledger.

The hardware identity comes from the udev database, through device-mapper, md and partition layers down to the physical
disk. The member's superblock must confirm it is the right disk. Two members with the same identity are both `Unknown`,
as are seed and zoned devices, and an unknown identity is never attributed.

The cost is that a record needs an observation before its scrub. An existing record stays `Unattributed` until the next
observed scrub. A filesystem that was never scrubbed needs two, because without a state file there is nothing to observe
before the first. `before_available` says whether a scrub started now could be attributed.

## Rebuild records

This part is optional. It serves machines that write a record when an array runs with a member missing, and clear it once
a scrub has verified the rebuild. `/etc/btrfs-scrub-verdict.conf` holds `key = value` lines; all three keys are required
and must be absolute paths.

| Key | Meaning |
| --- | --- |
| `legacy_dir` | a plain directory holding `<uuid>.rebuild-pending`; it must exist, even when empty |
| `record_root` | the parent of per-filesystem mounts; each `<uuid>/` is that filesystem's `/@btrfs-degraded` subvolume |
| `helper` | a program that says which filesystems keep records there |

Two filesystems can form a pair, each keeping a copy of the other's record: `<uuid>/<uuid>.rebuild-pending` is a
filesystem's own record, and `<peer>/witness-<uuid>.rebuild-pending` is the copy its peer holds.

The helper answers two questions. An exit status counts only together with the exact line on stdout, because a shell
script that crashes also exits 1.

| Call | Answer |
| --- | --- |
| `helper member <uuid>` | exit 0 and `member <uuid>`, or exit 1 and `not-member <uuid>`; anything else is "cannot tell" |
| `helper peer <uuid>` | exit 0 and the peer's UUID |

It runs with an empty environment, no input and a five-second limit.

`rebuild_pending` is then:

| Situation | Value |
| --- | --- |
| no configuration file | `null` |
| a record or witness was found | `true` |
| the configuration, the helper or any location could not be used | `true`, with a warning |
| every location was read and held nothing | `false` |

## Limits

- A scrub started by something other than btrfs-progs writes no state file, so the reader reports the older record or
  none.
- When `/var/lib/btrfs` is not writable, btrfs-progs scrubs without keeping a record.
- `t_start` is the wall clock when the scrub started. A time in the future is `Unknown`.

## Tests

`tests/fixtures/real/` holds 12 real state files with their UUIDs replaced. `tests/fixtures/synthetic/` holds cases
generated by a model of btrfs-progs' own write path, each with the source lines it follows. `tests/fixtures/golden/` pins
the JSON.
