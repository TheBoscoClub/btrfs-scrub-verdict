//! Device attribution ("order and content, never clocks"): which physical disk does a scrub record
//! belong to?
//!
//! A record is keyed by devid alone, and `btrfs replace` or remove+add puts a different disk under the same devid.
//! Wall clocks cannot be trusted to order a record against a later observation (a fast clock at scrub start makes the
//! old disk's `t_start` outrank its replacement's first sighting), so the rule reads only the ledger's APPEND ORDER
//! and WHAT EACH LINE SAW, plus the dev tree's `DEV_REPLACE` item as a clock-based backstop. Pure functions only.
#![forbid(unsafe_code)]

use crate::model::{Attribution, HwIdentity, Reasons, UnattributedReason};
use crate::replace::ReplaceStatus;

/// What the state file showed for a devid when a ledger line was written. "No record" and "could not read the file"
/// are different facts: only a READABLE file without a record for the devid is evidence that the record did not exist
/// yet (second review, C1: a passing read failure once let an old disk's record vouch for its successor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartSeen {
    /// The file was read and has no line for this devid.
    NoRecord,
    /// The file was missing, unreadable or malformed. Never counts as Before or Seen.
    Unreadable,
    /// The file was read and the devid's `t_start` was this.
    At(u64),
}

impl From<Option<u64>> for StartSeen {
    /// `None` = a readable file with no record; for the unreadable case use [`StartSeen::Unreadable`].
    fn from(t: Option<u64>) -> Self {
        t.map_or(Self::NoRecord, Self::At)
    }
}

/// One ledger line: what a device looked like when the reader saw something change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub devid: u64,
    pub hw_identity: HwIdentity,
    pub dev_uuid: String,
    /// What the state file held for this devid at that moment.
    pub t_start: StartSeen,
    /// Wall time and boot id: for people reading the file. The rule never reads them.
    pub time: u64,
    pub boot_id: String,
}

impl Observation {
    /// Does this line show exactly this disk (known identity, same btrfs device UUID)?
    #[must_use]
    pub fn is_disk(&self, identity: &HwIdentity, dev_uuid: &str) -> bool {
        matches!(
            (&self.hw_identity, identity),
            (HwIdentity::Known(a), HwIdentity::Known(b)) if a == b
        ) && self.dev_uuid == dev_uuid
    }
}

/// The ledger as the attribution rule sees it. A missing ledger is `Readable(vec![])`; only an unreadable or corrupt
/// one is `Unreadable`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LedgerView {
    Readable(Vec<Observation>),
    Unreadable,
}

#[derive(Debug, PartialEq, Eq)]
enum Chain {
    Intact,
    /// Lines exist but none forms Before then Seen for this disk, and nothing contradicts it.
    NotSeenAcrossTheStart,
    /// A line shows another identity or device UUID after the point the chain would have to hold from.
    Broken,
    NoLines,
}

/// Where the trailing run of lines showing this disk begins in `mine` (one devid's lines, in append order): just after
/// the last line that shows any other disk, or 0.
fn run_start(mine: &[&Observation], identity: &HwIdentity, dev_uuid: &str) -> usize {
    mine.iter()
        .rposition(|o| !o.is_disk(identity, dev_uuid))
        .map_or(0, |i| i + 1)
}

/// Could a scrub started now, after an observation, be attributed by the ledger as it stands? True when the identity is
/// known, the ledger is readable, and the trailing run of lines showing this disk under `devid` already holds a line
/// that read the state file (`NoRecord` or a `t_start`): that line is a Before for any record that begins later, and
/// the observation taken right before the scrub only extends the run. False otherwise, including every unknown.
///
/// Advice, never a verdict: `btrfs-rebuild-complete` reads it only to print one observe-and-scrub sequence or two when
/// the state file is missing. The scrub it advises is judged by [`attribute`] like any other, so a wrong
/// `true` costs one more scrub and can never pass a record.
#[must_use]
pub fn before_available(
    devid: u64,
    identity: &HwIdentity,
    dev_uuid: &str,
    ledger: &LedgerView,
) -> bool {
    let (HwIdentity::Known(_), LedgerView::Readable(observations)) = (identity, ledger) else {
        return false;
    };
    let mine: Vec<&Observation> = observations.iter().filter(|o| o.devid == devid).collect();
    mine[run_start(&mine, identity, dev_uuid)..]
        .iter()
        .any(|o| matches!(o.t_start, StartSeen::NoRecord | StartSeen::At(_)))
}

/// Before / Seen / Unbroken for one devid, in append order.
///
/// The disk is `(identity, dev_uuid)` as the member holds it NOW. Unbroken means every line after Before shows that
/// disk, so the chain lives in the trailing run of lines that show it. Seen must be the FIRST line for this devid,
/// from any disk, that carries `true_start`: an old record reappearing after a gap (or under a successor disk) is not
/// "seen" again. Before is a line of the run, ahead of Seen, from a readable file that lacked this record.
fn chain(
    devid: u64,
    identity: &HwIdentity,
    dev_uuid: &str,
    true_start: u64,
    observations: &[Observation],
) -> Chain {
    let mine: Vec<&Observation> = observations.iter().filter(|o| o.devid == devid).collect();
    if mine.is_empty() {
        return Chain::NoLines;
    }
    let run_start = run_start(&mine, identity, dev_uuid);
    let first_carrier = mine
        .iter()
        .position(|o| o.t_start == StartSeen::At(true_start));
    let intact = first_carrier.is_some_and(|c| {
        c >= run_start
            && mine[run_start..c]
                .iter()
                .any(|o| matches!(o.t_start, StartSeen::NoRecord | StartSeen::At(_)))
    });
    if intact {
        Chain::Intact
    } else if mine.iter().any(|o| !o.is_disk(identity, dev_uuid)) {
        Chain::Broken
    } else {
        Chain::NotSeenAcrossTheStart
    }
}

/// `BTRFS_IOCTL_DEV_REPLACE_STATE_NEVER_STARTED`: the item exists but no replace ever ran.
const REPLACE_NEVER_STARTED: u64 = 0;
/// `..._STATE_FINISHED` and `..._STATE_CANCELED`: the only states whose `time_stopped` means anything.
const REPLACE_FINISHED: u64 = 2;
const REPLACE_CANCELED: u64 = 3;
/// The kernel clears the source when a replace ends (`srcdev = NULL` while writing the item), so a FINISHED or CANCELED
/// item carries `src_devid == (u64)-1`. Seen on a real filesystem (kernel 7.0.3): only a replace still in
/// progress names its source.
const REPLACE_SRC_CLEARED: u64 = u64::MAX;

/// Could this item describe a replace of `devid`? A running replace names its source; an ended one names nobody, so it
/// is held against every devid (the ledger says which, when it can; the item alone cannot).
fn replace_concerns(info: &crate::replace::ReplaceInfo, devid: u64) -> bool {
    info.replace_state != REPLACE_NEVER_STARTED
        && (info.src_devid == devid || info.src_devid == REPLACE_SRC_CLEARED)
}

/// The replace was recorded as stopped strictly before the scrub began, so the scrub ran on the disk it left behind.
/// Anything else is refused: started or stopped in the scrub's own second (a live test saw a replace start in the
/// same second as a 0-second scrub, which "started after" missed), still running (`time_stopped` 0), or canceled
/// after the scrub began.
///
/// `time_stopped` is trusted only for FINISHED (2) and CANCELED (3): starting a replace sets `time_started` but does not
/// reset `time_stopped` (`dev-replace.c:661`), and a crash leaves SUSPENDED (:1216/:1230) without touching it, so a
/// STARTED or SUSPENDED item carries the previous replace's stop time. Those always count against the record.
fn replace_finished_before(info: &crate::replace::ReplaceInfo, true_start: u64) -> bool {
    matches!(info.replace_state, REPLACE_FINISHED | REPLACE_CANCELED)
        && info.time_stopped != 0
        && info.time_stopped < true_start
}

/// Decide whether the record of `devid` that began at `true_start` belongs to the disk holding `devid` now.
///
/// Reasons are reported in a fixed precedence (identity unknown, replaced after scrub, identity changed, no
/// observation before scrub, ledger unreadable, replace unreadable); the first is the primary reason. The
/// `DEV_REPLACE` item holds only the MOST RECENT replace, so that check is a backstop for a lost ledger, not the rule.
#[must_use]
pub fn attribute(
    devid: u64,
    identity: &HwIdentity,
    dev_uuid: &str,
    true_start: u64,
    ledger: &LedgerView,
    replace: &ReplaceStatus,
) -> Attribution {
    let mut unknown_identity = false;
    let mut replaced = false;
    let mut changed = false;
    let mut no_observation = false;
    let mut ledger_unreadable = false;
    let mut replace_unreadable = false;

    match (identity, ledger) {
        (HwIdentity::Known(_), LedgerView::Readable(obs)) => {
            match chain(devid, identity, dev_uuid, true_start, obs) {
                Chain::Intact => {}
                Chain::Broken => changed = true,
                Chain::NoLines | Chain::NotSeenAcrossTheStart => no_observation = true,
            }
        }
        (HwIdentity::Known(_), LedgerView::Unreadable) => ledger_unreadable = true,
        (_, LedgerView::Unreadable) => {
            unknown_identity = true;
            ledger_unreadable = true;
        }
        (_, LedgerView::Readable(_)) => unknown_identity = true,
    }
    match replace {
        ReplaceStatus::Known(Some(info))
            if replace_concerns(info, devid) && !replace_finished_before(info, true_start) =>
        {
            replaced = true;
        }
        ReplaceStatus::Known(_) => {}
        ReplaceStatus::Unreadable => replace_unreadable = true,
    }

    let ordered = [
        (unknown_identity, UnattributedReason::IdentityUnknown),
        (replaced, UnattributedReason::ReplacedAfterScrub),
        (changed, UnattributedReason::IdentityChanged),
        (no_observation, UnattributedReason::NoObservationBeforeScrub),
        (ledger_unreadable, UnattributedReason::LedgerUnreadable),
        (replace_unreadable, UnattributedReason::ReplaceUnreadable),
    ];
    let mut reasons = ordered.into_iter().filter(|(hit, _)| *hit).map(|(_, r)| r);
    match reasons.next() {
        None => Attribution::Attributed,
        Some(first) => Attribution::Unattributed(Reasons::new(first, reasons.collect())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replace::ReplaceInfo;

    fn id(s: &str) -> HwIdentity {
        HwIdentity::Known(s.to_owned())
    }

    /// One ledger line. `hw` "unknown" gives the unknown identity; the device UUID is `u-<hw>` so a different disk
    /// has a different UUID unless a test overrides it.
    fn obs(devid: u64, hw: &str, t_start: Option<u64>) -> Observation {
        Observation {
            devid,
            hw_identity: if hw == "unknown" {
                HwIdentity::Unknown
            } else {
                id(hw)
            },
            dev_uuid: format!("u-{hw}"),
            t_start: t_start.into(),
            time: 0,
            boot_id: "boot".into(),
        }
    }

    fn rep(src: u64, started: u64) -> ReplaceStatus {
        ReplaceStatus::Known(Some(ReplaceInfo {
            src_devid: src,
            replace_state: 2,
            time_started: started,
            time_stopped: started + 10,
        }))
    }

    const NONE: ReplaceStatus = ReplaceStatus::Known(None);
    const T: u64 = 5_000;

    fn att(hw: &str, ledger: &[Observation], t: u64) -> Attribution {
        attribute(
            1,
            &id(hw),
            &format!("u-{hw}"),
            t,
            &LedgerView::Readable(ledger.to_vec()),
            &NONE,
        )
    }

    fn reasons(a: &Attribution) -> Vec<UnattributedReason> {
        match a {
            Attribution::Unattributed(r) => r.all().to_vec(),
            _ => vec![],
        }
    }

    #[test]
    fn before_then_seen_with_the_same_disk_is_attributed() {
        let l = [obs(1, "A", None), obs(1, "A", Some(T))];
        assert_eq!(att("A", &l, T), Attribution::Attributed);
    }

    #[test]
    fn before_can_be_an_older_record_not_only_none() {
        let l = [obs(1, "A", Some(100)), obs(1, "A", Some(T))];
        assert_eq!(att("A", &l, T), Attribution::Attributed);
    }

    #[test]
    fn seen_without_a_before_is_not_attributed() {
        // The first sighting already carries the record: the disk may have been put in after the scrub.
        let l = [obs(1, "A", Some(T))];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::NoObservationBeforeScrub]
        );
    }

    #[test]
    fn before_without_seen_is_not_attributed() {
        let l = [obs(1, "A", None)];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::NoObservationBeforeScrub]
        );
        let l = [obs(1, "A", Some(100)), obs(1, "A", Some(200))];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::NoObservationBeforeScrub]
        );
    }

    #[test]
    fn seen_must_come_after_before_in_append_order() {
        let l = [obs(1, "A", Some(T)), obs(1, "A", None)];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::NoObservationBeforeScrub]
        );
    }

    #[test]
    fn empty_ledger_and_other_devids_do_not_vouch() {
        assert_eq!(
            reasons(&att("A", &[], T)),
            [UnattributedReason::NoObservationBeforeScrub]
        );
        let l = [obs(2, "A", None), obs(2, "A", Some(T))];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::NoObservationBeforeScrub]
        );
    }

    #[test]
    fn a_different_disk_after_seen_breaks_the_chain() {
        let l = [
            obs(1, "A", None),
            obs(1, "A", Some(T)),
            obs(1, "B", Some(T)),
        ];
        // Current member is B (replaced after the scrub): B never saw the record begin.
        assert_eq!(
            reasons(&att("B", &l, T)),
            [UnattributedReason::IdentityChanged]
        );
        // Current member is still A but a B line sits between: swapped out and back.
        let l = [
            obs(1, "A", None),
            obs(1, "A", Some(T)),
            obs(1, "B", Some(T)),
            obs(1, "A", Some(T)),
        ];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::IdentityChanged]
        );
    }

    #[test]
    fn a_different_disk_between_before_and_seen_breaks_the_chain() {
        let l = [obs(1, "A", None), obs(1, "B", None), obs(1, "A", Some(T))];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::IdentityChanged]
        );
    }

    #[test]
    fn a_mismatch_before_the_chain_starts_is_irrelevant() {
        // B was in the slot, then A was put in and observed before the scrub started.
        let l = [
            obs(1, "B", Some(50)),
            obs(1, "A", None),
            obs(1, "A", Some(T)),
        ];
        assert_eq!(att("A", &l, T), Attribution::Attributed);
    }

    #[test]
    fn same_identity_with_a_different_device_uuid_is_a_different_disk() {
        let mut other = obs(1, "A", Some(T));
        other.dev_uuid = "u-swapped".into();
        let l = [obs(1, "A", None), other];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::IdentityChanged]
        );
        // And the current member's UUID must match the lines' too.
        let l = [obs(1, "A", None), obs(1, "A", Some(T))];
        let a = attribute(
            1,
            &id("A"),
            "u-now-different",
            T,
            &LedgerView::Readable(l.to_vec()),
            &NONE,
        );
        assert_eq!(reasons(&a), [UnattributedReason::IdentityChanged]);
    }

    #[test]
    fn unknown_identity_lines_never_vouch_and_break_the_chain() {
        let l = [obs(1, "unknown", None), obs(1, "unknown", Some(T))];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::IdentityChanged]
        );
        let l = [
            obs(1, "A", None),
            obs(1, "unknown", None),
            obs(1, "A", Some(T)),
        ];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::IdentityChanged]
        );
    }

    #[test]
    fn unknown_current_identity_is_never_attributed() {
        let l = LedgerView::Readable(vec![obs(1, "unknown", None), obs(1, "unknown", Some(T))]);
        let a = attribute(1, &HwIdentity::Unknown, "u-unknown", T, &l, &NONE);
        assert_eq!(reasons(&a), [UnattributedReason::IdentityUnknown]);
    }

    #[test]
    fn unreadable_ledger_is_its_own_reason() {
        let a = attribute(1, &id("A"), "u-A", T, &LedgerView::Unreadable, &NONE);
        assert_eq!(reasons(&a), [UnattributedReason::LedgerUnreadable]);
        let a = attribute(
            1,
            &HwIdentity::Unknown,
            "x",
            T,
            &LedgerView::Unreadable,
            &NONE,
        );
        assert_eq!(
            reasons(&a),
            [
                UnattributedReason::IdentityUnknown,
                UnattributedReason::LedgerUnreadable
            ]
        );
    }

    // ---- the reviewer's scenarios --------------------------------------------------------------------------

    #[test]
    fn fast_clock_scenario_old_disks_record_never_vouches_for_its_replacement() {
        // Observer saw A at R-1d (no record). A scrub starts with a FAST clock: t_start = R+3d. A is replaced by B;
        // B is first seen at R+1h (real time) carrying A's record (t_start = T). Real time then passes R+3d.
        // The old clock rule ("an observation at or before T") would call B's first sighting "before T" once real
        // time passed T, or vouch for it. Order and content: B has no line with a different t_start before it.
        let t = 10_000_000;
        let l = [
            obs(1, "A", None),    // observed at R-1d
            obs(1, "A", Some(t)), // A's scrub seen
            obs(1, "B", Some(t)), // B arrives carrying A's record: first sighting already has T
        ];
        let a = att("B", &l, t);
        assert!(matches!(a, Attribution::Unattributed(_)), "{a:?}");
        assert_eq!(reasons(&a), [UnattributedReason::IdentityChanged]);
        // The same ledger still attributes A's own record if A were the member (it is not).
        assert_eq!(att("A", &l[..2], t), Attribution::Attributed);
    }

    #[test]
    fn swap_before_first_sighting_scenario() {
        // A observed before; scrub T runs on A; A is replaced by B before any observer run; then B(T) is observed.
        let l = [obs(1, "A", None), obs(1, "B", Some(T))];
        let a = att("B", &l, T);
        assert!(matches!(a, Attribution::Unattributed(_)), "{a:?}");
        assert_eq!(reasons(&a), [UnattributedReason::IdentityChanged]);
    }

    #[test]
    fn a_fresh_scrub_on_the_replacement_is_attributed() {
        let t2 = 9_000;
        let l = [
            obs(1, "A", None),
            obs(1, "A", Some(T)),
            obs(1, "B", Some(T)),
            obs(1, "B", Some(t2)),
        ];
        // B's own later scrub t2 is preceded by B's line with t_start T != t2.
        assert_eq!(att("B", &l, t2), Attribution::Attributed);
    }

    // ---- second review, C1 -------------------------------------------------------------------------------------

    fn obs_s(devid: u64, hw: &str, t_start: StartSeen) -> Observation {
        Observation {
            t_start,
            ..obs(devid, hw, None)
        }
    }

    #[test]
    fn unreadable_is_never_a_before_and_never_a_seen() {
        let l = [obs_s(1, "A", StartSeen::Unreadable), obs(1, "A", Some(T))];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::NoObservationBeforeScrub]
        );
        let l = [obs(1, "A", None), obs_s(1, "A", StartSeen::Unreadable)];
        assert_eq!(
            reasons(&att("A", &l, T)),
            [UnattributedReason::NoObservationBeforeScrub]
        );
        // An unreadable moment between a good Before and Seen is harmless.
        let l = [
            obs(1, "A", None),
            obs_s(1, "A", StartSeen::Unreadable),
            obs(1, "A", Some(T)),
        ];
        assert_eq!(att("A", &l, T), Attribution::Attributed);
    }

    #[test]
    fn seen_must_be_the_first_line_for_the_devid_carrying_t() {
        // The reviewer's sequence: A scrubbed (T); B reuses the devid and shows T at once; the file goes unreadable
        // once and comes back with T. B's later T line is not the first carrier of T.
        let l = [
            obs(1, "A", None),
            obs(1, "A", Some(T)),
            obs(1, "B", Some(T)),
            obs_s(1, "B", StartSeen::Unreadable),
            obs(1, "B", Some(T)),
        ];
        assert!(matches!(att("B", &l, T), Attribution::Unattributed(_)));
        // Same, with the unreadable moment recorded as "no record" (old behaviour): first-carrier still refuses.
        let l = [
            obs(1, "A", None),
            obs(1, "A", Some(T)),
            obs(1, "B", Some(T)),
            obs(1, "B", None),
            obs(1, "B", Some(T)),
        ];
        assert!(matches!(att("B", &l, T), Attribution::Unattributed(_)));
    }

    #[test]
    fn the_first_carrier_may_be_followed_by_more_lines_of_the_same_disk() {
        let l = [
            obs(1, "A", None),
            obs(1, "A", Some(T)),
            obs(1, "A", Some(T + 5)),
            obs(1, "A", Some(T)),
        ];
        // T reappears after another record, but the first carrier of T is inside the run with a Before ahead of it.
        assert_eq!(att("A", &l, T), Attribution::Attributed);
    }

    #[test]
    fn a_carrier_of_t_before_the_run_refuses_even_when_the_run_has_its_own_before_and_seen() {
        let l = [
            obs(1, "A", Some(T)),
            obs(1, "B", None),
            obs(1, "B", Some(T)),
        ];
        assert!(matches!(att("B", &l, T), Attribution::Unattributed(_)));
    }

    // ---- DEV_REPLACE backstop --------------------------------------------------------------------------------

    #[test]
    fn replace_of_this_devid_after_the_scrub_refuses_even_with_a_perfect_ledger() {
        let l = LedgerView::Readable(vec![obs(1, "A", None), obs(1, "A", Some(T))]);
        let a = attribute(1, &id("A"), "u-A", T, &l, &rep(1, T + 1));
        assert_eq!(reasons(&a), [UnattributedReason::ReplacedAfterScrub]);
    }

    #[test]
    fn replace_check_stands_alone_when_the_ledger_is_missing() {
        let l = LedgerView::Readable(vec![]);
        let got = reasons(&attribute(1, &id("A"), "u-A", T, &l, &rep(1, T + 100)));
        assert_eq!(got[0], UnattributedReason::ReplacedAfterScrub);
        assert!(got.contains(&UnattributedReason::NoObservationBeforeScrub));
    }

    #[test]
    fn replace_boundaries_and_other_devids() {
        let l = LedgerView::Readable(vec![obs(1, "A", None), obs(1, "A", Some(T))]);
        let at = |status: &ReplaceStatus| attribute(1, &id("A"), "u-A", T, &l, status);
        let stopped = |src: u64, started: u64, stopped: u64| {
            ReplaceStatus::Known(Some(ReplaceInfo {
                src_devid: src,
                replace_state: 2,
                time_started: started,
                time_stopped: stopped,
            }))
        };
        // Finished strictly before the scrub began: fine.
        assert_eq!(at(&stopped(1, T - 50, T - 1)), Attribution::Attributed);
        // Stopped in the scrub's own second, or after it: refused.
        assert_eq!(
            reasons(&at(&stopped(1, T - 50, T))),
            [UnattributedReason::ReplacedAfterScrub]
        );
        assert_eq!(
            reasons(&at(&stopped(1, T - 50, T + 1))),
            [UnattributedReason::ReplacedAfterScrub]
        );
        // Started and stopped in the scrub's second (the live-proof case): refused.
        assert_eq!(
            reasons(&at(&stopped(1, T, T))),
            [UnattributedReason::ReplacedAfterScrub]
        );
        // Still running / never stopped (time_stopped 0): refused, however early it started.
        assert_eq!(
            reasons(&at(&stopped(1, T - 500, 0))),
            [UnattributedReason::ReplacedAfterScrub]
        );
        // Another devid's replace is irrelevant; no item at all is fine.
        assert_eq!(at(&stopped(2, T, T + 900)), Attribution::Attributed);
        assert_eq!(at(&NONE), Attribution::Attributed);
    }

    #[test]
    fn an_ended_replace_names_no_source_and_is_held_against_every_devid() {
        // Kernel 7.0.3, real item after a finished replace: `src devid -1`, state FINISHED, start == stop == T.
        let l = LedgerView::Readable(vec![obs(1, "A", None), obs(1, "A", Some(T))]);
        let ended = |state: u64, started: u64, stopped: u64| {
            ReplaceStatus::Known(Some(ReplaceInfo {
                src_devid: u64::MAX,
                replace_state: state,
                time_started: started,
                time_stopped: stopped,
            }))
        };
        for devid in [1, 2, 7] {
            let l = LedgerView::Readable(vec![obs(devid, "A", None), obs(devid, "A", Some(T))]);
            let a = attribute(devid, &id("A"), "u-A", T, &l, &ended(2, T, T));
            assert_eq!(
                reasons(&a),
                [UnattributedReason::ReplacedAfterScrub],
                "finished, devid {devid}"
            );
            let a = attribute(devid, &id("A"), "u-A", T, &l, &ended(3, T, T + 5));
            assert_eq!(
                reasons(&a),
                [UnattributedReason::ReplacedAfterScrub],
                "canceled, devid {devid}"
            );
        }
        // An old ended replace (stopped before the scrub) is harmless.
        assert_eq!(
            attribute(1, &id("A"), "u-A", T, &l, &ended(2, T - 90, T - 80)),
            Attribution::Attributed
        );
        // An item that records no replace at all (NEVER_STARTED, zero times) never refuses anything.
        assert_eq!(
            attribute(1, &id("A"), "u-A", T, &l, &ended(0, 0, 0)),
            Attribution::Attributed
        );
        // A source that names ANOTHER devid is still about that devid only.
        let other = ReplaceStatus::Known(Some(ReplaceInfo {
            src_devid: 2,
            replace_state: 1,
            time_started: T,
            time_stopped: 0,
        }));
        assert_eq!(
            attribute(1, &id("A"), "u-A", T, &l, &other),
            Attribution::Attributed
        );
    }

    #[test]
    fn a_started_or_suspended_item_carries_the_previous_replaces_stop_time_and_is_not_trusted() {
        // dev-replace.c:661 sets time_started without clearing time_stopped; a crash leaves SUSPENDED (:1216/:1230)
        // without touching it. So only FINISHED (2) and CANCELED (3) items have a meaningful time_stopped.
        let l = LedgerView::Readable(vec![obs(1, "A", None), obs(1, "A", Some(T))]);
        for (state, name) in [(1_u64, "STARTED"), (4, "SUSPENDED")] {
            for src in [1_u64, u64::MAX] {
                let old_stop = ReplaceStatus::Known(Some(ReplaceInfo {
                    src_devid: src,
                    replace_state: state,
                    time_started: T + 50,
                    time_stopped: T - 1000, // the PREVIOUS replace's stop, long before the scrub
                }));
                let a = attribute(1, &id("A"), "u-A", T, &l, &old_stop);
                assert_eq!(
                    reasons(&a),
                    [UnattributedReason::ReplacedAfterScrub],
                    "{name} src {src}"
                );
            }
        }
        // FINISHED and CANCELED with the same old stop time are trusted: they stopped before the scrub.
        for state in [2_u64, 3] {
            let done = ReplaceStatus::Known(Some(ReplaceInfo {
                src_devid: 1,
                replace_state: state,
                time_started: T - 1010,
                time_stopped: T - 1000,
            }));
            assert_eq!(
                attribute(1, &id("A"), "u-A", T, &l, &done),
                Attribution::Attributed,
                "state {state}"
            );
        }
    }

    #[test]
    fn unreadable_replace_item_fails_closed() {
        let l = LedgerView::Readable(vec![obs(1, "A", None), obs(1, "A", Some(T))]);
        let a = attribute(1, &id("A"), "u-A", T, &l, &ReplaceStatus::Unreadable);
        assert_eq!(reasons(&a), [UnattributedReason::ReplaceUnreadable]);
    }

    #[test]
    fn both_failures_are_reported_replaced_first() {
        let l = LedgerView::Readable(vec![
            obs(1, "A", None),
            obs(1, "A", Some(T)),
            obs(1, "B", Some(T)),
        ]);
        let a = attribute(1, &id("A"), "u-A", T, &l, &rep(1, T + 5));
        assert_eq!(
            reasons(&a),
            [
                UnattributedReason::ReplacedAfterScrub,
                UnattributedReason::IdentityChanged
            ]
        );
    }

    /// One readable line of the current disk in the trailing run is enough; unreadable lines, other devids,
    /// lines of another disk before the run, an unknown identity and an unreadable ledger are not.
    #[test]
    fn before_available_needs_a_readable_line_of_this_disk_in_the_trailing_run() {
        let ba = |hw: &str, l: &[Observation]| {
            before_available(
                1,
                &id(hw),
                &format!("u-{hw}"),
                &LedgerView::Readable(l.to_vec()),
            )
        };
        let un = |hw| obs_s(1, hw, StartSeen::Unreadable);
        assert!(!ba("A", &[]));
        assert!(!ba("A", &[un("A"), un("A")]));
        assert!(ba("A", &[obs(1, "A", None)]));
        assert!(ba("A", &[obs(1, "A", Some(100)), un("A")]));
        assert!(ba("A", &[un("A"), obs(1, "A", Some(100)), un("A")]));
        // another devid's readable line does not count
        assert!(!ba("A", &[obs(2, "A", None), un("A")]));
        // a readable line of A before B took the slot does not count for B, nor for A after B
        assert!(!ba("B", &[obs(1, "A", None), un("B")]));
        assert!(!ba("A", &[obs(1, "A", None), un("B"), un("A")]));
        assert!(ba("A", &[obs(1, "A", None), un("B"), obs(1, "A", Some(7))]));
        // same identity, other device UUID: another disk
        let mut other = obs(1, "A", None);
        other.dev_uuid = "u-other".into();
        assert!(!ba("A", &[other, un("A")]));
        // unknown current identity, unreadable ledger
        let l = vec![obs(1, "A", None)];
        assert!(!before_available(
            1,
            &HwIdentity::Unknown,
            "u-A",
            &LedgerView::Readable(l)
        ));
        assert!(!before_available(
            1,
            &id("A"),
            "u-A",
            &LedgerView::Unreadable
        ));
    }

    /// `before_available` predicts `attribute` — when it is true, the next scrub (a new `t_start`) observed
    /// after an unreadable pre-scrub line is attributed; when false, it is not.
    #[test]
    fn before_available_predicts_the_next_scrubs_attribution() {
        let un = |hw| obs_s(1, hw, StartSeen::Unreadable);
        for history in [
            vec![],
            vec![un("A")],
            vec![obs(1, "A", Some(100))],
            vec![obs(1, "A", None), un("B")],
            vec![obs(1, "B", None), un("A")],
            vec![un("B"), obs(1, "A", Some(100))],
        ] {
            let predicted =
                before_available(1, &id("A"), "u-A", &LedgerView::Readable(history.clone()));
            let mut l = history.clone();
            l.push(un("A")); // the observation right before the scrub, state file still missing
            l.push(obs(1, "A", Some(T))); // the first sighting of the new record
            let got = att("A", &l, T) == Attribution::Attributed;
            assert_eq!(predicted, got, "history {history:?}");
        }
    }

    #[test]
    fn is_disk_needs_known_identity_and_uuid() {
        let o = obs(1, "A", None);
        assert!(o.is_disk(&id("A"), "u-A"));
        assert!(!o.is_disk(&id("A"), "other"));
        assert!(!o.is_disk(&id("B"), "u-A"));
        assert!(!o.is_disk(&HwIdentity::Unknown, "u-A"));
        assert!(!obs(1, "unknown", None).is_disk(&HwIdentity::Unknown, "u-unknown"));
    }
}
