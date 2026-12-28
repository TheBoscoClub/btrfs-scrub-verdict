# Security Policy

## Supported versions

Only the latest commit on `main` is supported.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's
[private vulnerability reporting](https://github.com/TheBoscoClub/btrfs-scrub-verdict/security/advisories/new) and
include what you did, what happened, and what an attacker could gain.

## What this program can do

`btrfs-scrub-verdict` runs as root. It reads btrfs-progs' state files, the udev database and each member's superblock,
makes read-only btrfs ioctls, and writes only its own ledger in `/var/lib/btrfs-scrub-verdict`. When
`/etc/btrfs-scrub-verdict.conf` names a record helper, it runs that program as root, so keep the file and the helper
writable by root only. The systemd service drops everything the observer does not need.
