//! The verdict vocabulary. No type here implements `Default`: a defaultable verdict invites `unwrap_or_default()`,
//! which is exactly the "missing data silently becomes clean" failure this crate exists to remove
//!. Every enum is `#[non_exhaustive]`, so a consumer must handle new variants.
#![forbid(unsafe_code)]

use serde::Serialize;

use crate::clock::Timestamp;

/// The 13 counters the state file carries, each kept separate. `unverified_errors` is deliberately NOT a field: the
/// file does not hold it, and reporting it as 0 would be inventing data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Counters {
    pub read_errors: u64,
    pub csum_errors: u64,
    pub verify_errors: u64,
    pub super_errors: u64,
    pub malloc_errors: u64,
    pub uncorrectable_errors: u64,
    pub corrected_errors: u64,
    pub no_csum: u64,
    pub csum_discards: u64,
    pub data_extents_scrubbed: u64,
    pub tree_extents_scrubbed: u64,
    pub data_bytes_scrubbed: u64,
    pub tree_bytes_scrubbed: u64,
}

impl Counters {
    /// `read + csum + verify + super + malloc + uncorrectable`. Crude by design: read, csum and verify errors also
    /// count blocks that were later corrected. Judges pick this named total or the raw counters; they never invent
    /// their own sum. Saturating, so a corrupt huge value cannot wrap to a small (clean-looking) one.
    #[must_use]
    pub fn errors_uncorrected(&self) -> u64 {
        self.read_errors
            .saturating_add(self.csum_errors)
            .saturating_add(self.verify_errors)
            .saturating_add(self.super_errors)
            .saturating_add(self.malloc_errors)
            .saturating_add(self.uncorrectable_errors)
    }

    /// [`Self::errors_uncorrected`] plus `corrected_errors`.
    #[must_use]
    pub fn errors_including_corrected(&self) -> u64 {
        self.errors_uncorrected()
            .saturating_add(self.corrected_errors)
    }
}

/// Why a verdict could not be formed. Never converted to 0, "never scrubbed" or "clean".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    /// `/var/lib/btrfs/scrub.status.<fsuuid>` does not exist (whole filesystem).
    NoStateFile,
    /// The state file exists but could not be read.
    StateFileUnreadable,
    /// The first line is not `scrub status:1`.
    BadVersion,
    /// A line or field does not parse, a required key is missing, or the file is truncated.
    MalformedStateFile,
    /// A line's filesystem UUID differs from the mount's.
    UuidMismatch,
    /// Two lines carry the same devid.
    DuplicateDevid,
    /// A time is impossible: finish before start, resume before start, or beyond the clock slack in the future.
    ImpossibleTime,
    /// `BTRFS_IOC_SCRUB_PROGRESS` failed with something other than "not running".
    KernelProgressFailed,
}

/// What the kernel says about one devid right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Liveness {
    /// `BTRFS_IOC_SCRUB_PROGRESS` succeeded: a scrub is live on this devid.
    Running,
    /// The ioctl returned `ENOTCONN`: no scrub on this devid.
    NotRunning,
    /// The ioctl failed some other way; the answer is unknown.
    Failed,
}

/// The six outcomes of the scrub vocabulary, plus an explicit `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(tag = "outcome", content = "reason")]
pub enum Outcome {
    /// Kernel reports a live scrub (btrfs CLI: "running").
    Running,
    /// `finished:1`, `canceled:0`, nothing running (CLI: "finished").
    Finished,
    /// `canceled:1`, nothing running (CLI: "aborted"). Tested before `Finished`: progs sets both flags.
    Canceled,
    /// Neither flag, nothing running: a crash or reboot mid-scrub (CLI: "interrupted").
    Interrupted,
    /// A valid state file with no line for this devid. Note: `btrfs scrub start /dev/X` rewrites the file with that one
    /// device only, so every other member reads `NeverRun` afterwards.
    NeverRun,
    /// No verdict could be formed; the reason says why.
    Unknown(UnknownReason),
}

/// A member's hardware identity, derived from the udev database (see `identity`). `Unknown` is never attributed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HwIdentity {
    Known(String),
    Unknown,
}

impl HwIdentity {
    /// The ledger/JSON spelling. `Unknown` renders as the literal `unknown`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Known(s) => s,
            Self::Unknown => "unknown",
        }
    }
}

impl Serialize for HwIdentity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Why a record is not attributed to the disk that holds its devid now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum UnattributedReason {
    /// No ledger observation of this devid at or before the record's `true_start`.
    NoObservationBeforeScrub,
    /// The ledger shows a different hardware identity under this devid at or after the scrub.
    IdentityChanged,
    /// The member's hardware identity cannot be derived now.
    IdentityUnknown,
    /// The dev tree's `DEV_REPLACE` item shows a replace of this devid that started after `true_start`.
    ReplacedAfterScrub,
    /// The ledger exists but cannot be read or parsed.
    LedgerUnreadable,
    /// The `DEV_REPLACE` item could not be read (an addition to the spec's list; fail-closed).
    ReplaceUnreadable,
}

/// One or more reasons, first = primary. Non-empty by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reasons(Vec<UnattributedReason>);

impl Reasons {
    #[must_use]
    pub fn new(first: UnattributedReason, rest: Vec<UnattributedReason>) -> Self {
        let mut all = vec![first];
        all.extend(rest);
        Self(all)
    }

    /// The first (highest-precedence) reason.
    #[must_use]
    pub fn primary(&self) -> UnattributedReason {
        self.0[0]
    }

    #[must_use]
    pub fn all(&self) -> &[UnattributedReason] {
        &self.0
    }
}

impl Serialize for Reasons {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

/// Whether a record belongs to the disk that holds its devid now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(tag = "attribution", content = "attribution_reasons")]
pub enum Attribution {
    Attributed,
    Unattributed(Reasons),
    /// There is no record to attribute (`NeverRun`, `Unknown`, or a stale record under a new live scrub).
    NotApplicable,
}

/// The facts read from one device's record. Present only when a valid current record exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordFacts {
    /// `t_start`: the ORIGINAL start, carried through every resume.
    pub true_start: Timestamp,
    /// `t_resumed`, or `None` when the scrub was never resumed.
    pub last_resume: Option<Timestamp>,
    pub resumed: bool,
    /// Summed duration of all segments.
    pub duration_s: u64,
    /// Present for `Finished` and `Canceled` only.
    pub finish_time: Option<Timestamp>,
    /// `Some(true)` = `t_start + duration`; `Some(false)` = state-file mtime upper bound; `None` with no finish time.
    pub finish_exact: Option<bool>,
    pub counters: Counters,
    pub errors_uncorrected: u64,
    pub errors_including_corrected: u64,
    /// `true_start + 72 h`: resuming after this wastes a scrub that can never count.
    pub resume_counts_until: Timestamp,
    /// Keys the state file carried for this device that this reader does not know (a newer progs). Parsing goes on;
    /// the keys are reported so a consumer can notice. Omitted when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
}

/// The verdict for one device of the filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceVerdict {
    pub devid: u64,
    pub path: String,
    #[serde(flatten)]
    pub outcome: Outcome,
    #[serde(flatten)]
    pub record: Option<RecordFacts>,
    pub hw_identity: HwIdentity,
    pub dev_uuid: String,
    #[serde(flatten)]
    pub attribution: Attribution,
    pub complete_pass: bool,
    /// Record keeping, not a judged fact: the state file's `t_start` for this devid exactly as the file holds it, set
    /// whenever the file parses and has a line for this devid, whatever the outcome (also for `Unknown`, e.g.
    /// `impossible_time` under a slow clock, and for `Running`). `None` (JSON `null`) when the devid has no line or the
    /// file could not be read or parsed. Never compared with a clock here; it exists so an identity record (the
    /// degraded-boot `scrub_seen=` line) can name a record the verdict withholds.
    pub raw_t_start: Option<u64>,
    /// Advice, not a judged fact: would a scrub started now, right after an observation, be attributed by the ledger as
    /// it stands (it already holds a line of this disk, with no other disk after it, that read the state file)? Set for
    /// every outcome from the ledger alone ([`crate::attribution::before_available`]); `false` for an unknown identity
    /// or an unreadable ledger. `btrfs-rebuild-complete` reads it only to choose between one observe-and-scrub
    /// sequence and two when the state file is missing. Never part of any verdict.
    pub before_available: bool,
}

/// State-file bookkeeping at filesystem level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateFileInfo {
    pub path: String,
    pub mtime: Option<Timestamp>,
    /// Set when the file as a whole could not be used (`no_state_file`, `malformed_state_file`, ...).
    pub unknown_reason: Option<UnknownReason>,
}

/// The reader's output for one mounted filesystem. Schema v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FsVerdict {
    pub schema_version: u32,
    pub reader_version: String,
    pub fsuuid: String,
    pub mount: String,
    pub state_file: StateFileInfo,
    pub any_running: bool,
    /// A rebuild scrub is owed. True when this filesystem's own record `/run/btrfs-degraded/rec/<uuid>/<uuid>.rebuild-pending`
    /// exists, or its witness `witness-<uuid>.rebuild-pending` exists in any other record directory under
    /// `/run/btrfs-degraded/rec/`, or the legacy `/var/lib/btrfs-degraded/<uuid>.rebuild-pending` exists. Fails closed:
    /// if the own record directory is not mounted as the `@btrfs-degraded` subvolume of this filesystem, or any location
    /// could not be read, the answer is unknown and reported as true (a warning says why). False only when every
    /// location was read successfully and held no record.
    pub rebuild_pending: bool,
    pub devices: Vec<DeviceVerdict>,
    /// Devids that have a record in the state file but no device in the filesystem now.
    pub orphan_devids: Vec<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(vals: [u64; 7]) -> Counters {
        Counters {
            read_errors: vals[0],
            csum_errors: vals[1],
            verify_errors: vals[2],
            super_errors: vals[3],
            malloc_errors: vals[4],
            uncorrectable_errors: vals[5],
            corrected_errors: vals[6],
            no_csum: 1000,
            csum_discards: 2000,
            data_extents_scrubbed: 3000,
            tree_extents_scrubbed: 4000,
            data_bytes_scrubbed: 5000,
            tree_bytes_scrubbed: 6000,
        }
    }

    #[test]
    fn named_totals_include_exactly_their_terms() {
        // Powers of two: any dropped, doubled or mis-signed term changes the sum uniquely.
        let k = c([1, 2, 4, 8, 16, 32, 64]);
        assert_eq!(k.errors_uncorrected(), 63);
        assert_eq!(k.errors_including_corrected(), 127);
    }

    #[test]
    fn informational_counters_never_enter_the_totals() {
        let k = c([0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(k.errors_uncorrected(), 0);
        assert_eq!(k.errors_including_corrected(), 0);
    }

    #[test]
    fn totals_saturate_instead_of_wrapping() {
        let k = c([u64::MAX, 1, 0, 0, 0, 0, 1]);
        assert_eq!(k.errors_uncorrected(), u64::MAX);
        assert_eq!(k.errors_including_corrected(), u64::MAX);
    }

    #[test]
    fn reasons_keep_order_and_primary() {
        let r = Reasons::new(
            UnattributedReason::ReplacedAfterScrub,
            vec![UnattributedReason::IdentityChanged],
        );
        assert_eq!(r.primary(), UnattributedReason::ReplacedAfterScrub);
        assert_eq!(
            r.all(),
            [
                UnattributedReason::ReplacedAfterScrub,
                UnattributedReason::IdentityChanged
            ]
        );
    }

    #[test]
    fn hw_identity_spellings() {
        assert_eq!(HwIdentity::Known("wwn:0x1".into()).as_str(), "wwn:0x1");
        assert_eq!(HwIdentity::Unknown.as_str(), "unknown");
        assert_eq!(
            serde_json::to_string(&HwIdentity::Unknown).unwrap(),
            "\"unknown\""
        );
    }

    #[test]
    fn outcome_json_shapes() {
        let f = serde_json::to_value(Outcome::Finished).unwrap();
        assert_eq!(f, serde_json::json!({"outcome": "Finished"}));
        let u = serde_json::to_value(Outcome::Unknown(UnknownReason::NoStateFile)).unwrap();
        assert_eq!(
            u,
            serde_json::json!({"outcome": "Unknown", "reason": "no_state_file"})
        );
    }
}
