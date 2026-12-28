//! Synthetic cases, derived from btrfs-progs v7.1 `cmds/scrub.c`'s own write path rather than
//! from belief. `Model` replays exactly what progs does to its in-memory stats and then serialises with
//! `scrub_write_file`'s key order; the resulting files are persisted in `tests/fixtures/synthetic/` (with a `.why`
//! naming the progs lines each case follows) and this test fails if the persisted file drifts from the model.
//!
//! Regenerate after a deliberate change: `BSV_REGEN_FIXTURES=1 cargo test --test progs_model`.
//!
//! progs facts used (line numbers are v7.1 `cmds/scrub.c`):
//! * fresh start: `stats.t_start = now` (1558), `resumed = NULL` (1442); the file is rewritten from the new stats.
//! * while running: `canceled=0, finished=0` (955-957), `duration = now - t_start` each cycle (1061).
//! * when the ioctl returns: `duration = end - t_start` (968), `canceled = !!ret` (969), `finished = 1` (974).
//!   So an operator cancel yields `canceled:1|finished:1`.
//! * resume chooses a device when `last.canceled || !last.finished` (1430-1434); otherwise the device is SKIPPED
//!   (1435-1438) and its stats are copied back unchanged with `finished = 1` (1549-1553).
//! * the merge on write (`scrub_resumed_stats`, 802-829): counters summed, `last_physical` copied,
//!   `t_resumed = segment t_start`, `t_start = original t_start`, `duration = previous + segment`.
//! * the file is written whole and renamed (917-925), at the end of the run (1123, 1702), so its mtime is the end of
//!   the last segment.
mod common;

use std::fs;
use std::path::PathBuf;

use btrfs_scrub_verdict::clock::Timestamp;
use btrfs_scrub_verdict::model::{Attribution, FsVerdict, Liveness, Outcome};

const FSID: &str = "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01";
const S: u64 = 1_790_000_000; // original start of the scrub under test
const H72: u64 = 72 * 3_600;

#[derive(Clone, Debug)]
struct Rec {
    devid: u64,
    /// data_extents, tree_extents, data_bytes, tree_bytes, read, csum, verify, no_csum, csum_discards, super,
    /// malloc, uncorrectable, corrected — the order of `scrub_write_file` (848-871).
    c: [u64; 13],
    last_physical: u64,
    t_start: u64,
    t_resumed: u64,
    duration: u64,
    canceled: u8,
    finished: u8,
}

enum End {
    /// The ioctl returned 0 (`ret == 0`).
    Finished,
    /// The ioctl returned an error (operator cancel, removed device): `canceled = !!ret` = 1, `finished = 1`.
    Canceled,
    /// The last periodic write before a crash: flags still 0, duration = write time - t_start.
    Running,
}

fn counters(seed: u64) -> [u64; 13] {
    // Distinct, deterministic values so a swapped or unsummed field changes the result.
    std::array::from_fn(|i| seed + u64::try_from(i).unwrap())
}

/// A fresh `btrfs scrub start` segment (no resume): `resumed = NULL`.
fn fresh(devid: u64, t_start: u64, seg_duration: u64, end: &End, seed: u64) -> Rec {
    let (canceled, finished) = match end {
        End::Finished => (0, 1),
        End::Canceled => (1, 1),
        End::Running => (0, 0),
    };
    Rec {
        devid,
        c: counters(seed),
        last_physical: seed * 1000,
        t_start,
        t_resumed: 0,
        duration: seg_duration,
        canceled,
        finished,
    }
}

/// `scrub_resumed_stats`: merge a resumed segment into the previous record.
fn resume(prev: &Rec, seg_start: u64, seg_duration: u64, end: &End, seed: u64) -> Rec {
    let seg = fresh(prev.devid, seg_start, seg_duration, end, seed);
    Rec {
        devid: prev.devid,
        c: std::array::from_fn(|i| prev.c[i] + seg.c[i]),
        last_physical: seg.last_physical,
        t_start: prev.t_start,
        t_resumed: seg.t_start,
        duration: prev.duration + seg.duration,
        canceled: seg.canceled,
        finished: seg.finished,
    }
}

/// A device the resume SKIPPED (last scrub finished and not canceled): old stats, `finished = 1` (1549-1553).
fn skip(prev: &Rec) -> Rec {
    assert!(
        prev.finished == 1 && prev.canceled == 0,
        "progs only skips finished, uncancelled devices"
    );
    prev.clone()
}

fn write_file(recs: &[Rec]) -> String {
    let names = [
        "data_extents_scrubbed",
        "tree_extents_scrubbed",
        "data_bytes_scrubbed",
        "tree_bytes_scrubbed",
        "read_errors",
        "csum_errors",
        "verify_errors",
        "no_csum",
        "csum_discards",
        "super_errors",
        "malloc_errors",
        "uncorrectable_errors",
        "corrected_errors",
    ];
    let mut out = String::from("scrub status:1\n");
    for r in recs {
        out.push_str(&format!("{FSID}:{}", r.devid));
        for (n, v) in names.iter().zip(r.c) {
            out.push_str(&format!("|{n}:{v}"));
        }
        out.push_str(&format!(
            "|last_physical:{}|t_start:{}|t_resumed:{}|duration:{}|canceled:{}|finished:{}\n",
            r.last_physical, r.t_start, r.t_resumed, r.duration, r.canceled, r.finished
        ));
    }
    out
}

struct Case {
    name: &'static str,
    why: &'static str,
    recs: Vec<Rec>,
    mtime: u64,
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/synthetic")
}

/// Every case, built by replaying progs' write path.
fn cases() -> Vec<Case> {
    let mut v = Vec::new();

    // 1. Scrub, cancel after 1h, resume a day later, finish 2h after resuming: well inside 72 h of the original start.
    let first = [
        fresh(1, S, 3_600, &End::Canceled, 10),
        fresh(2, S, 3_500, &End::Canceled, 20),
    ];
    let r = [
        resume(&first[0], S + 86_400, 7_200, &End::Finished, 100),
        resume(&first[1], S + 86_400, 7_000, &End::Finished, 200),
    ];
    v.push(Case {
        name: "resumed-within-72h",
        why: "scrub.c:1558 (t_start=now), 968-974 (cancel => canceled:1 finished:1), 1430-1434 (resume picks canceled devices), 822-825 (merge: t_resumed=segment start, t_start=original, duration summed). mtime = end of the resumed segment (917-925, 1702).",
        recs: r.to_vec(),
        mtime: S + 86_400 + 7_200,
    });

    // 2. Same, but the resume only starts 83 h in: the pass cannot count.
    let r = [
        resume(&first[0], S + 300_000, 1_000, &End::Finished, 100),
        resume(&first[1], S + 300_000, 900, &End::Finished, 200),
    ];
    v.push(Case {
        name: "resumed-past-72h",
        why: "As resumed-within-72h, resumed 300000 s after the original start. The true start is carried (scrub.c:823), so the 72 h rule is measured from it, not from t_resumed.",
        recs: r.to_vec(),
        mtime: S + 301_000,
    });

    // 3. Cancel, resume, cancel, resume, cancel, resume, finish: three resumes. t_start stays the original (823).
    let a = fresh(1, S, 1_000, &End::Canceled, 10);
    let b = resume(&a, S + 10_000, 500, &End::Canceled, 20);
    let c = resume(&b, S + 20_000, 500, &End::Canceled, 30);
    let d = resume(&c, S + 30_000, 800, &End::Finished, 40);
    v.push(Case {
        name: "resumed-three-times",
        why: "scrub.c:822-825 applied three times: each resume's `data->resumed` is the previous MERGED record, so t_start stays the first start and duration keeps summing; t_resumed is the latest segment's start.",
        recs: vec![d],
        mtime: S + 30_800,
    });

    // 4. Canceled, then an operator starts a brand new scrub (not a resume): the file is rewritten from the new stats.
    let _canceled = fresh(1, S, 400, &End::Canceled, 10);
    let new_start = S + 5_000;
    let again = fresh(1, new_start, 6_000, &End::Finished, 50);
    v.push(Case {
        name: "canceled-then-fresh-start",
        why: "scrub.c:1442 (`resumed = NULL` when not resuming) and 1558: a fresh start overwrites the whole file; nothing of the canceled record survives, t_resumed is 0.",
        recs: vec![again],
        mtime: new_start + 6_000,
    });

    // 5. The shape of an operator cancel: canceled:1 AND finished:1.
    v.push(Case {
        name: "canceled-with-finished",
        why: "scrub.c:968-974: duration = end - t_start, canceled = !!ret, finished = 1 — so `scrub cancel` leaves canceled:1|finished:1.",
        recs: vec![fresh(1, S, 3_000, &End::Canceled, 10), fresh(2, S, 3_100, &End::Canceled, 20)],
        mtime: S + 3_100,
    });

    // 6. Crash/reboot mid-scrub: last periodic write has both flags 0.
    v.push(Case {
        name: "interrupted",
        why: "scrub.c:955-957 (flags 0 while running) and 1061 (duration refreshed each cycle); the final write at 1123 never happens after a crash, so the file keeps canceled:0|finished:0.",
        recs: vec![fresh(1, S, 4_000, &End::Running, 10), fresh(2, S, 4_000, &End::Running, 20)],
        mtime: S + 4_000,
    });

    // 7. `scrub resume` over a filesystem where dev 1 finished long ago and dev 2 was canceled: dev 1 is skipped.
    let old = S - 5_000_000;
    let dev1 = fresh(1, old, 20_000, &End::Finished, 10);
    let dev2_first = fresh(2, old, 3_000, &End::Canceled, 20);
    let dev2 = resume(&dev2_first, S, 9_000, &End::Finished, 200);
    v.push(Case {
        name: "skipped-by-resume",
        why: "scrub.c:1435-1438 (device finished and not canceled => skip), 1549-1553 (stats copied back unchanged, finished=1), 803 (a skipped device is written as-is). Dev 1 keeps its old record; dev 2 is resumed and merged.",
        recs: vec![skip(&dev1), dev2],
        mtime: S + 9_000,
    });

    // 8. Mixed: dev 1 finished, dev 2 died mid-scrub (a fresh scrub, nothing resumed).
    v.push(Case {
        name: "mixed-finished-and-interrupted",
        why: "scrub.c:968-974 for dev 1 (finished), 955-957/1061 for dev 2 (its thread never returned): each device carries its own flags in the same file.",
        recs: vec![fresh(1, S, 2_000, &End::Finished, 10), fresh(2, S, 1_500, &End::Running, 20)],
        mtime: S + 2_000,
    });

    // 9. A resumed scrub, mid-run: flags 0 (data->stats of the running segment), t_resumed set by the merge.
    let first = fresh(1, S, 1_000, &End::Canceled, 10);
    let running = resume(&first, S + 8_000, 600, &End::Running, 30);
    v.push(Case {
        name: "resumed-running",
        why: "scrub.c:822-825 applied to a segment that has not ended: canceled/finished copied from the running segment (820-821) = 0|0, t_resumed = segment start.",
        recs: vec![running],
        mtime: S + 8_600,
    });
    v
}

fn persisted(name: &str, ext: &str) -> PathBuf {
    dir().join(format!("{name}.{ext}"))
}

#[test]
fn persisted_fixtures_match_the_progs_model() {
    let regen = std::env::var_os("BSV_REGEN_FIXTURES").is_some();
    for c in cases() {
        let text = write_file(&c.recs);
        let why = format!("{}\nmtime={}\n", c.why, c.mtime);
        if regen {
            fs::write(persisted(c.name, "status"), &text).unwrap();
            fs::write(persisted(c.name, "why"), &why).unwrap();
        }
        assert_eq!(
            fs::read_to_string(persisted(c.name, "status")).unwrap(),
            text,
            "{} drifted",
            c.name
        );
        assert_eq!(
            fs::read_to_string(persisted(c.name, "why")).unwrap(),
            why,
            "{} why drifted",
            c.name
        );
    }
}

fn run(name: &str, liveness: &[(u64, Liveness)], now: u64) -> FsVerdict {
    let c = cases()
        .into_iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no case {name}"));
    let text = fs::read_to_string(persisted(name, "status")).unwrap();
    let members = liveness
        .iter()
        .map(|&(d, l)| common::member(d, l))
        .collect();
    common::verdict(FSID, &text, c.mtime, members, now)
}

const IDLE12: [(u64, Liveness); 2] = [(1, Liveness::NotRunning), (2, Liveness::NotRunning)];
const NOW: u64 = S + 1_000_000;

#[test]
fn resumed_within_72h_is_one_complete_pass() {
    let v = run("resumed-within-72h", &IDLE12, NOW);
    for d in &v.devices {
        let r = d.record.as_ref().unwrap();
        assert_eq!(d.outcome, Outcome::Finished);
        assert!(r.resumed && d.complete_pass);
        assert_eq!(
            r.true_start,
            Timestamp::new(S),
            "the ORIGINAL start, not the resume"
        );
        assert_eq!(r.last_resume, Some(Timestamp::new(S + 86_400)));
        assert_eq!(r.finish_time, Some(Timestamp::new(S + 86_400 + 7_200)));
        assert_eq!(r.finish_exact, Some(false));
        assert_eq!(r.resume_counts_until, Timestamp::new(S + H72));
    }
    assert_eq!(
        v.devices[0].record.as_ref().unwrap().duration_s,
        3_600 + 7_200,
        "segments summed"
    );
    assert_eq!(
        v.devices[1].record.as_ref().unwrap().duration_s,
        3_500 + 7_000
    );
}

#[test]
fn resumed_past_72h_is_finished_but_not_a_complete_pass() {
    let v = run("resumed-past-72h", &IDLE12, NOW);
    for d in &v.devices {
        assert_eq!(d.outcome, Outcome::Finished);
        assert!(!d.complete_pass, "finish - true_start = 301000 s > 72 h");
        assert_eq!(d.record.as_ref().unwrap().true_start, Timestamp::new(S));
    }
}

#[test]
fn resumed_three_times_carries_the_first_start_and_sums_everything() {
    let v = run("resumed-three-times", &[(1, Liveness::NotRunning)], NOW);
    let r = v.devices[0].record.as_ref().unwrap();
    assert_eq!(r.true_start, Timestamp::new(S));
    assert_eq!(r.last_resume, Some(Timestamp::new(S + 30_000)));
    assert_eq!(r.duration_s, 1_000 + 500 + 500 + 800);
    assert_eq!(
        r.counters.read_errors,
        14 + 24 + 34 + 44,
        "counter 4 (read_errors) = seed+4 summed over 4 segments"
    );
    assert!(
        v.devices[0].complete_pass,
        "finish S+30800 is well inside 72 h"
    );
}

#[test]
fn canceled_then_fresh_start_forgets_the_cancel() {
    let v = run(
        "canceled-then-fresh-start",
        &[(1, Liveness::NotRunning)],
        NOW,
    );
    let d = &v.devices[0];
    let r = d.record.as_ref().unwrap();
    assert_eq!(d.outcome, Outcome::Finished);
    assert!(!r.resumed && r.last_resume.is_none());
    assert_eq!(
        r.true_start,
        Timestamp::new(S + 5_000),
        "the new scrub's start"
    );
    assert_eq!(r.finish_exact, Some(true));
    assert_eq!(r.finish_time, Some(Timestamp::new(S + 11_000)));
    assert!(d.complete_pass);
}

#[test]
fn canceled_with_finished_set_is_canceled() {
    let v = run("canceled-with-finished", &IDLE12, NOW);
    for d in &v.devices {
        assert_eq!(
            d.outcome,
            Outcome::Canceled,
            "canceled is tested before finished"
        );
        assert!(!d.complete_pass);
    }
    assert_eq!(
        v.devices[0].record.as_ref().unwrap().finish_time,
        Some(Timestamp::new(S + 3_000))
    );
}

#[test]
fn interrupted_is_both_flags_zero_with_nothing_running() {
    let v = run("interrupted", &IDLE12, NOW);
    for d in &v.devices {
        assert_eq!(d.outcome, Outcome::Interrupted);
        assert!(!d.complete_pass && d.record.as_ref().unwrap().finish_time.is_none());
    }
    assert!(!v.any_running);
}

#[test]
fn same_file_with_the_kernel_running_is_running() {
    let v = run(
        "interrupted",
        &[(1, Liveness::Running), (2, Liveness::Running)],
        S + 4_010,
    );
    assert!(v.any_running);
    assert!(v.devices.iter().all(|d| d.outcome == Outcome::Running));
}

#[test]
fn device_skipped_by_the_resume_keeps_its_own_old_record() {
    let v = run("skipped-by-resume", &IDLE12, NOW);
    let (d1, d2) = (&v.devices[0], &v.devices[1]);
    assert_eq!(
        d1.record.as_ref().unwrap().true_start,
        Timestamp::new(S - 5_000_000)
    );
    assert!(!d1.record.as_ref().unwrap().resumed);
    assert!(d1.complete_pass, "an unresumed pass has no 72 h limit");
    assert!(d2.record.as_ref().unwrap().resumed);
    assert_eq!(
        d2.record.as_ref().unwrap().true_start,
        Timestamp::new(S - 5_000_000),
        "dev 2 resumed from the old start"
    );
    assert!(
        !d2.complete_pass,
        "resumed ~58 days after its original start: past 72 h"
    );
}

#[test]
fn mixed_devices_are_judged_individually() {
    let v = run("mixed-finished-and-interrupted", &IDLE12, NOW);
    assert_eq!(v.devices[0].outcome, Outcome::Finished);
    assert_eq!(v.devices[1].outcome, Outcome::Interrupted);
    assert!(v.devices[0].complete_pass && !v.devices[1].complete_pass);
}

#[test]
fn resumed_running_reports_progress_facts() {
    let v = run("resumed-running", &[(1, Liveness::Running)], S + 8_610);
    let d = &v.devices[0];
    let r = d.record.as_ref().unwrap();
    assert_eq!(d.outcome, Outcome::Running);
    assert!(r.resumed && r.finish_time.is_none());
    assert_eq!(r.true_start, Timestamp::new(S));
}

#[test]
fn every_synthetic_device_is_attributed_when_the_ledger_vouches() {
    for c in cases() {
        let text = fs::read_to_string(persisted(c.name, "status")).unwrap();
        let members = c
            .recs
            .iter()
            .map(|r| common::member(r.devid, Liveness::NotRunning))
            .collect();
        let v = common::verdict(FSID, &text, c.mtime, members, NOW);
        assert!(
            v.devices
                .iter()
                .all(|d| d.attribution == Attribution::Attributed),
            "{}",
            c.name
        );
    }
}

// ---- corruption of a real progs-written file (progs only ever writes whole files, so these come from outside) ----

fn base_text() -> String {
    let c = &cases()[0];
    write_file(&c.recs)
}

fn unknown_for(text: &str) -> Vec<Outcome> {
    let v = common::verdict(
        FSID,
        text,
        S + 99_999,
        vec![common::member(1, Liveness::NotRunning)],
        NOW,
    );
    v.devices.iter().map(|d| d.outcome).collect()
}

#[test]
fn damaged_files_are_unknown_with_the_right_reason() {
    use btrfs_scrub_verdict::model::UnknownReason as U;
    let good = base_text();
    let cases: Vec<(String, U)> = vec![
        (good[..good.len() - 40].to_owned(), U::MalformedStateFile),
        (
            good.replacen("scrub status:1", "scrub status:9", 1),
            U::BadVersion,
        ),
        (
            format!("{good}{}", good.lines().nth(1).unwrap().to_owned() + "\n"),
            U::DuplicateDevid,
        ),
        (
            good.replace(FSID, "00000000-0000-0000-0000-000000000000"),
            U::UuidMismatch,
        ),
        (
            good.replacen("|read_errors:", "|read_errors:abc", 1),
            U::MalformedStateFile,
        ),
        (String::new(), U::MalformedStateFile),
    ];
    for (text, reason) in cases {
        assert_eq!(unknown_for(&text), [Outcome::Unknown(reason)], "{reason:?}");
    }
}

#[test]
fn resume_before_start_and_future_times_are_unknown() {
    use btrfs_scrub_verdict::model::UnknownReason as U;
    let rec = Rec {
        devid: 1,
        c: counters(1),
        last_physical: 1,
        t_start: S,
        t_resumed: S - 1,
        duration: 9,
        canceled: 0,
        finished: 1,
    };
    assert_eq!(
        unknown_for(&write_file(&[rec])),
        [Outcome::Unknown(U::ImpossibleTime)]
    );
    let future = Rec {
        devid: 1,
        c: counters(1),
        last_physical: 1,
        t_start: NOW + 10_000,
        t_resumed: 0,
        duration: 9,
        canceled: 0,
        finished: 1,
    };
    assert_eq!(
        unknown_for(&write_file(&[future])),
        [Outcome::Unknown(U::ImpossibleTime)]
    );
}
