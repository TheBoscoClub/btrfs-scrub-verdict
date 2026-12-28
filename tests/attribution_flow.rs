//! Attribution end to end through the real ledger file: `observe` (what the timer and the pre-scrub step do), then
//! `read_ledger` and `attribute` (what the reader does). The scenarios are the review's: no clock is trusted, so the
//! "wall time" passed to `observe` is deliberately wrong or reversed.
use std::fs;
use std::path::{Path, PathBuf};

use btrfs_scrub_verdict::attribution::{LedgerView, StartSeen, attribute};
use btrfs_scrub_verdict::ledger::{Sighting, ledger_path, observe, read_ledger};
use btrfs_scrub_verdict::model::{Attribution, HwIdentity, UnattributedReason};
use btrfs_scrub_verdict::replace::ReplaceStatus;

const FS: &str = "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01";
const DAY: u64 = 86_400;
const R: u64 = 1_790_000_000;

struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("bsv-flow-{}-{tag}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn disk(name: &str) -> (HwIdentity, String) {
    (
        HwIdentity::Known(format!("wwn:{name}")),
        format!("uuid-{name}"),
    )
}

fn sight(name: &str, t_start: Option<u64>) -> Sighting {
    let (hw, u) = disk(name);
    Sighting {
        devid: 1,
        hw_identity: hw,
        dev_uuid: u,
        t_start: t_start.into(),
    }
}

/// The state file could not be read at that moment.
fn unreadable_sight(name: &str) -> Sighting {
    Sighting {
        t_start: StartSeen::Unreadable,
        ..sight(name, None)
    }
}

fn see(dir: &Path, name: &str, t_start: Option<u64>, wall: u64) {
    observe(dir, FS, &[sight(name, t_start)], wall, "boot").unwrap();
}

fn verdict(dir: &Path, member: &str, t: u64, replace: &ReplaceStatus) -> Attribution {
    let (hw, u) = disk(member);
    attribute(1, &hw, &u, t, &read_ledger(&ledger_path(dir, FS)), replace)
}

fn primary(a: &Attribution) -> Option<UnattributedReason> {
    match a {
        Attribution::Unattributed(r) => Some(r.primary()),
        _ => None,
    }
}

const NO_REPLACE: ReplaceStatus = ReplaceStatus::Known(None);

#[test]
fn the_ordinary_case_is_attributed_whatever_the_clock_says() {
    for skew in [0_i64, 3 * 86_400, -2 * 86_400] {
        let d = Dir::new(&format!("ok{skew}"));
        let t = u64::try_from(i64::try_from(R).unwrap() + skew).unwrap(); // scrub start by a skewed clock
        see(d.path(), "A", None, R - DAY); // observed before the scrub
        see(d.path(), "A", Some(t), R + 1); // observed while the record exists
        assert_eq!(
            verdict(d.path(), "A", t, &NO_REPLACE),
            Attribution::Attributed,
            "skew {skew}"
        );
    }
}

#[test]
fn fast_clock_scenario_from_the_review_is_unattributed() {
    // Observe A at R-1d. A scrub runs with a clock 3 days FAST: T = R+3d. The disk is replaced by B (which carries
    // A's record, since the file is keyed by devid); B is first observed at R+1h. Later real time passes R+3d.
    // A clock rule ("an observation at or before T") would let B's later sightings vouch; the order rule does not.
    let d = Dir::new("fast");
    let t = R + 3 * DAY;
    see(d.path(), "A", None, R - DAY);
    see(d.path(), "A", Some(t), R + 600); // A's scrub seen
    see(d.path(), "B", Some(t), R + 3600); // replacement recorded later, already carrying T
    see(d.path(), "B", Some(t), R + 3 * DAY + 5); // time has passed T: still the same line (nothing changed)
    let a = verdict(d.path(), "B", t, &NO_REPLACE);
    assert!(matches!(a, Attribution::Unattributed(_)), "{a:?}");
    assert_eq!(primary(&a), Some(UnattributedReason::IdentityChanged));
    // The old disk's record would have been fine for A, had A stayed.
    let da = Dir::new("fast-a");
    see(da.path(), "A", None, R - DAY);
    see(da.path(), "A", Some(t), R + 600);
    assert_eq!(
        verdict(da.path(), "A", t, &NO_REPLACE),
        Attribution::Attributed
    );
}

#[test]
fn swap_before_first_sighting_is_unattributed() {
    // A observed before; the scrub (T) runs on A; A is replaced by B before any observer run; then B(T) is observed.
    let d = Dir::new("swap");
    let t = R + 100;
    see(d.path(), "A", None, R - DAY);
    see(d.path(), "B", Some(t), R + DAY);
    let a = verdict(d.path(), "B", t, &NO_REPLACE);
    assert!(matches!(a, Attribution::Unattributed(_)), "{a:?}");
}

#[test]
fn a_fresh_scrub_after_the_replacement_is_attributed_again() {
    let d = Dir::new("fresh");
    let t1 = R + 100;
    see(d.path(), "A", None, R - DAY);
    see(d.path(), "A", Some(t1), R + 200);
    see(d.path(), "B", Some(t1), R + DAY); // replaced
    let t2 = R + 2 * DAY;
    see(d.path(), "B", Some(t2), R + 2 * DAY + 60); // B's own scrub, seen
    assert_eq!(
        verdict(d.path(), "B", t2, &NO_REPLACE),
        Attribution::Attributed
    );
    assert!(
        matches!(
            verdict(d.path(), "B", t1, &NO_REPLACE),
            Attribution::Unattributed(_)
        ),
        "the old record stays refused"
    );
}

#[test]
fn a_backwards_wall_clock_changes_nothing() {
    let d = Dir::new("back");
    let t = R + 100;
    see(d.path(), "A", None, R + 10 * DAY); // recorded with a wildly wrong (future) wall time
    see(d.path(), "A", Some(t), 5); // and one with a clock stuck near the epoch
    assert_eq!(
        verdict(d.path(), "A", t, &NO_REPLACE),
        Attribution::Attributed
    );
}

#[test]
fn deleting_the_ledger_cannot_attribute_anything() {
    let d = Dir::new("lost");
    let t = R + 100;
    see(d.path(), "A", None, R);
    see(d.path(), "A", Some(t), R + 1);
    fs::remove_file(ledger_path(d.path(), FS)).unwrap();
    assert_eq!(
        primary(&verdict(d.path(), "A", t, &NO_REPLACE)),
        Some(UnattributedReason::NoObservationBeforeScrub)
    );
}

#[test]
fn a_torn_ledger_does_not_wedge_observation_and_records_become_unattributed() {
    let d = Dir::new("torn");
    let t = R + 100;
    see(d.path(), "A", None, R);
    see(d.path(), "A", Some(t), R + 1);
    assert_eq!(
        verdict(d.path(), "A", t, &NO_REPLACE),
        Attribution::Attributed
    );
    // A power cut leaves half a line behind (a legacy non-atomic writer, or damage).
    let p = ledger_path(d.path(), FS);
    let mut text = fs::read_to_string(&p).unwrap();
    text.push_str("1\twwn:A\tuu");
    fs::write(&p, &text).unwrap();
    assert_eq!(read_ledger(&p), LedgerView::Unreadable);
    // The next observation still succeeds ...
    let report = observe(d.path(), FS, &[sight("A", Some(t))], R + 2, "boot").unwrap();
    // ... sets the corrupt file aside, keeps it, and starts fresh.
    let aside = report.set_aside.expect("set aside");
    assert_eq!(fs::read_to_string(aside).unwrap(), text);
    // The record is Unattributed (no "before" line survives), fail safe.
    assert_eq!(
        primary(&verdict(d.path(), "A", t, &NO_REPLACE)),
        Some(UnattributedReason::NoObservationBeforeScrub)
    );
}

#[test]
fn removed_and_readded_disk_with_a_shared_serial_is_caught_by_the_device_uuid() {
    // A bridge that reports one serial for every bay: identity is equal, the btrfs device UUID differs.
    let d = Dir::new("uuid");
    let t = R + 100;
    let same_hw = |u: &str, ts: Option<u64>| Sighting {
        devid: 1,
        hw_identity: HwIdentity::Known("wwn:shared".into()),
        dev_uuid: u.into(),
        t_start: ts.into(),
    };
    observe(d.path(), FS, &[same_hw("old", None)], 1, "b").unwrap();
    observe(d.path(), FS, &[same_hw("old", Some(t))], 2, "b").unwrap();
    observe(d.path(), FS, &[same_hw("new", Some(t))], 3, "b").unwrap();
    let a = attribute(
        1,
        &HwIdentity::Known("wwn:shared".into()),
        "new",
        t,
        &read_ledger(&ledger_path(d.path(), FS)),
        &NO_REPLACE,
    );
    assert!(matches!(a, Attribution::Unattributed(_)), "{a:?}");
}

// ---- second review, C1: a passing read failure must not let an old disk's record vouch for its successor ----------

#[test]
fn c1_unreadable_state_file_between_sightings_cannot_launder_a_replacement() {
    // A is scrubbed (T_A). A is removed and B added reusing the devid; B's first sighting already shows T_A (the
    // file is keyed by devid). The state file then fails to read once, and comes back showing T_A again.
    let d = Dir::new("c1");
    let t_a = R + 100;
    see(d.path(), "A", None, R - DAY);
    see(d.path(), "A", Some(t_a), R + 200);
    see(d.path(), "B", Some(t_a), R + DAY);
    observe(d.path(), FS, &[unreadable_sight("B")], R + DAY + 1, "boot").unwrap();
    see(d.path(), "B", Some(t_a), R + DAY + 2);
    let a = verdict(d.path(), "B", t_a, &NO_REPLACE);
    assert!(
        matches!(a, Attribution::Unattributed(_)),
        "A's scrub must not vouch for B: {a:?}"
    );
}

#[test]
fn c1_the_same_sequence_without_a_distinct_unreadable_token_is_still_refused_by_first_carrier() {
    // Even if the unreadable moment were recorded as "no record", T_A was first carried by A's line.
    let d = Dir::new("c1b");
    let t_a = R + 100;
    see(d.path(), "A", None, R - DAY);
    see(d.path(), "A", Some(t_a), R + 200);
    see(d.path(), "B", Some(t_a), R + DAY);
    see(d.path(), "B", None, R + DAY + 1);
    see(d.path(), "B", Some(t_a), R + DAY + 2);
    assert!(matches!(
        verdict(d.path(), "B", t_a, &NO_REPLACE),
        Attribution::Unattributed(_)
    ));
}

#[test]
fn c1_an_unreadable_moment_on_the_same_disk_does_not_break_a_good_record() {
    let d = Dir::new("c1c");
    let t = R + 100;
    see(d.path(), "A", None, R);
    observe(d.path(), FS, &[unreadable_sight("A")], R + 1, "boot").unwrap();
    see(d.path(), "A", Some(t), R + 2);
    assert_eq!(
        verdict(d.path(), "A", t, &NO_REPLACE),
        Attribution::Attributed
    );
}

#[test]
fn c1_a_restart_in_the_same_second_on_the_same_disk_stays_attributed() {
    // Two scrubs whose t_start is the same second: the second changes nothing the ledger sees, so no new line.
    let d = Dir::new("c1d");
    let t = R + 100;
    see(d.path(), "A", None, R);
    see(d.path(), "A", Some(t), R + 1);
    let again = observe(d.path(), FS, &[sight("A", Some(t))], R + 2, "boot").unwrap();
    assert_eq!(again.written, 0);
    assert_eq!(
        verdict(d.path(), "A", t, &NO_REPLACE),
        Attribution::Attributed
    );
}

#[test]
fn c1_a_state_file_that_does_not_exist_yet_is_not_a_before() {
    let d = Dir::new("c1e");
    let t = R + 100;
    observe(d.path(), FS, &[unreadable_sight("A")], R, "boot").unwrap(); // no file yet
    see(d.path(), "A", Some(t), R + 1); // the first scrub's file appears
    assert!(
        matches!(
            verdict(d.path(), "A", t, &NO_REPLACE),
            Attribution::Unattributed(_)
        ),
        "one more scrub is needed"
    );
}
