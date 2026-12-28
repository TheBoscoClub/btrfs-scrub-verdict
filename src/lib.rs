//! `btrfs-scrub-verdict`: one shared reader of btrfs scrub records.
//!
//! The reader answers "what happened" (per-device outcome, true start, finish, counters, complete pass,
//! attribution); each consumer keeps its own policy. Design: `docs/ARCHITECTURE.md`.
//!
//! Layering: [`state`] (pure parse), then [`judge`] (pure mapping and the 72 h rule), then [`attribution`] (pure
//! continuity and replace rule), then [`collect`] (assembly; the live gatherer needs root and a btrfs mount).
//! Seed devices and zoned devices read hardware identity `unknown` (fail closed): their records are never attributed.
//! All `unsafe` is in [`ioctl`]; every other module is `#![forbid(unsafe_code)]`.
#![deny(unsafe_code)]

pub mod attribution;
pub mod cli;
pub mod clock;
pub mod collect;
pub mod identity;
pub mod ioctl;
pub mod judge;
pub mod ledger;
pub mod model;
pub mod replace;
pub mod state;

#[cfg(test)]
mod testutil;

pub use collect::{ReadError, read_verdict};
pub use judge::judge_outcome;
pub use model::FsVerdict;
pub use state::parse_state_file;
