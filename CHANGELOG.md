# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-28

First public version.

### Added

- **Reader and command line** — per-device outcome, true start, finish time, counters, complete pass and disk
  attribution from btrfs-progs' state file and the kernel's live status, as a library and as versioned JSON
- **Observer units** — a systemd service and hourly timer that record which disk sits behind each device number
- **`/etc/btrfs-scrub-verdict.conf`** — names where a machine keeps its rebuild records

### Changed

- **`rebuild_pending` can be `null`** — a machine with no configuration has no answer, where 0.1.0 (never published)
  always said `true`. A configuration that exists but cannot be used still reads `true`
