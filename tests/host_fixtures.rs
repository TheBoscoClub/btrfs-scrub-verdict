//! 12 real state files (`tests/fixtures/real/`, copied from `/var/lib/btrfs/` with the UUIDs replaced, and with
//! `MTIMES.txt` recording each file's mtime), read through the same pipeline the CLI uses. Every expectation below is
//! a fact read off the file itself (`t_start`, `t_resumed`, `duration`, flags); the mtime column supplies the finish
//! upper bound of the two resumed records.
mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use btrfs_scrub_verdict::clock::Timestamp;
use btrfs_scrub_verdict::model::{FsVerdict, Liveness, Outcome};
use btrfs_scrub_verdict::parse_state_file;

const NOW: u64 = 1_792_500_000; // after every mtime in the corpus (the newest is 1792421276)
const H72: u64 = 72 * 3_600;

fn host_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/real")
}

fn mtimes() -> BTreeMap<String, u64> {
    fs::read_to_string(host_dir().join("MTIMES.txt"))
        .unwrap()
        .lines()
        .map(|l| {
            let (t, name) = l.split_once(' ').unwrap();
            (
                name.trim()
                    .strip_prefix("scrub.status.")
                    .unwrap()
                    .to_owned(),
                t.parse().unwrap(),
            )
        })
        .collect()
}

fn read(fsid: &str) -> FsVerdict {
    let text = fs::read_to_string(host_dir().join(format!("scrub.status.{fsid}"))).unwrap();
    let recs = parse_state_file(&text, fsid).unwrap_or_else(|e| panic!("{fsid}: {e}"));
    let members = recs
        .iter()
        .map(|r| common::member(r.devid, Liveness::NotRunning))
        .collect();
    common::verdict(fsid, &text, mtimes()[fsid], members, NOW)
}

#[test]
fn corpus_is_the_twelve_files_and_each_parses() {
    let m = mtimes();
    assert_eq!(m.len(), 12);
    let mut devices = 0;
    for fsid in m.keys() {
        let v = read(fsid);
        assert_eq!(v.state_file.unknown_reason, None, "{fsid}");
        assert!(v.orphan_devids.is_empty());
        devices += v.devices.len();
    }
    assert_eq!(devices, 27, "12 files, 27 device records");
}

fn all_finished_complete(fsid: &str, devs: usize) {
    let v = read(fsid);
    assert_eq!(v.devices.len(), devs, "{fsid}");
    for d in &v.devices {
        let r = d.record.as_ref().unwrap();
        assert_eq!(d.outcome, Outcome::Finished, "{fsid}:{}", d.devid);
        assert!(d.complete_pass && !r.resumed, "{fsid}:{}", d.devid);
        assert_eq!(r.finish_exact, Some(true));
        let rec_end = r.true_start.unix + r.duration_s;
        assert_eq!(r.finish_time, Some(Timestamp::new(rec_end)));
        assert_eq!(r.errors_including_corrected, 0, "healthy file");
    }
}

#[test]
fn single_pass_finished_files() {
    all_finished_complete("0a1b2c02-4e5f-4a6b-8c7d-9e8f0a1b2c02", 6);
    all_finished_complete("0a1b2c03-4e5f-4a6b-8c7d-9e8f0a1b2c03", 2);
    all_finished_complete("0a1b2c06-4e5f-4a6b-8c7d-9e8f0a1b2c06", 1);
    all_finished_complete("0a1b2c07-4e5f-4a6b-8c7d-9e8f0a1b2c07", 1);
    all_finished_complete("0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01", 2);
    all_finished_complete("0a1b2c0a-4e5f-4a6b-8c7d-9e8f0a1b2c0a", 2);
    all_finished_complete("0a1b2c0b-4e5f-4a6b-8c7d-9e8f0a1b2c0b", 4);
}

#[test]
fn exact_numbers_from_a_two_device_raid1_file() {
    let v = read("0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01");
    let (d1, d2) = (
        v.devices[0].record.as_ref().unwrap(),
        v.devices[1].record.as_ref().unwrap(),
    );
    assert_eq!(d1.true_start, Timestamp::new(1_792_411_874));
    assert_eq!(d1.finish_time, Some(Timestamp::new(1_792_411_874 + 9_402)));
    assert_eq!(d2.finish_time, Some(Timestamp::new(1_792_411_874 + 9_379)));
    assert_eq!(
        d1.counters.no_csum, 54_790_742,
        "informational, not an error"
    );
    assert_eq!(d1.errors_uncorrected, 0);
}

#[test]
fn resumed_past_72h_is_not_a_complete_pass() {
    // 0a1b2c04: t_start 1788320340 (original), t_resumed 1790878974, file mtime 1790879971.
    let v = read("0a1b2c04-4e5f-4a6b-8c7d-9e8f0a1b2c04");
    for d in &v.devices {
        let r = d.record.as_ref().unwrap();
        assert_eq!(d.outcome, Outcome::Finished);
        assert!(r.resumed);
        assert_eq!(r.true_start, Timestamp::new(1_788_320_340));
        assert_eq!(r.last_resume, Some(Timestamp::new(1_790_878_974)));
        assert_eq!(r.finish_time, Some(Timestamp::new(1_790_879_971)));
        assert_eq!(r.finish_exact, Some(false));
        assert_eq!(
            r.finish_time.as_ref().unwrap().unix - r.true_start.unix,
            2_559_631,
            "> H72 = {H72}"
        );
        assert!(
            !d.complete_pass,
            "finished ~29.6 days after its original start"
        );
        assert_eq!(r.resume_counts_until, Timestamp::new(1_788_320_340 + H72));
    }
}

#[test]
fn resumed_within_72h_is_a_complete_pass() {
    // 0a1b2c09: t_start 1790841900, t_resumed 1790982073, mtime 1791003868: 161968 s = 44.99 h after the original start.
    let v = read("0a1b2c09-4e5f-4a6b-8c7d-9e8f0a1b2c09");
    for d in &v.devices {
        let r = d.record.as_ref().unwrap();
        assert!(r.resumed && d.complete_pass && d.outcome == Outcome::Finished);
        assert_eq!(r.true_start, Timestamp::new(1_790_841_900));
        assert_eq!(r.finish_time, Some(Timestamp::new(1_791_003_868)));
        assert_eq!(r.finish_exact, Some(false));
    }
    assert_eq!(
        v.devices[0].record.as_ref().unwrap().duration_s,
        32_743,
        "summed duration of both segments"
    );
    assert_eq!(v.devices[1].record.as_ref().unwrap().duration_s, 37_904);
}

#[test]
fn cancel_record_with_uncorrectable_read_errors() {
    // 0a1b2c05: canceled:1|finished:1, 16 read + 16 uncorrectable errors on each device.
    let v = read("0a1b2c05-4e5f-4a6b-8c7d-9e8f0a1b2c05");
    for d in &v.devices {
        let r = d.record.as_ref().unwrap();
        assert_eq!(d.outcome, Outcome::Canceled);
        assert!(!d.complete_pass);
        assert_eq!(r.errors_uncorrected, 32);
        assert_eq!(r.errors_including_corrected, 32);
        assert_eq!(r.counters.corrected_errors, 0);
    }
}

#[test]
fn flags_zero_records_with_nothing_running_are_interrupted() {
    // 0a1b2c08 (2 devices) and 0a1b2c0c (1 device): canceled:0|finished:0.
    for (fsid, n) in [
        ("0a1b2c08-4e5f-4a6b-8c7d-9e8f0a1b2c08", 2),
        ("0a1b2c0c-4e5f-4a6b-8c7d-9e8f0a1b2c0c", 1),
    ] {
        let v = read(fsid);
        assert_eq!(v.devices.len(), n);
        for d in &v.devices {
            assert_eq!(d.outcome, Outcome::Interrupted, "{fsid}");
            assert!(!d.complete_pass && d.record.as_ref().unwrap().finish_time.is_none());
        }
    }
}

#[test]
fn a_member_missing_from_a_real_file_is_never_run() {
    let fsid = "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01";
    let text = fs::read_to_string(host_dir().join(format!("scrub.status.{fsid}"))).unwrap();
    let members = [1, 2, 3]
        .map(|d| common::member(d, Liveness::NotRunning))
        .to_vec();
    let v = common::verdict(fsid, &text, mtimes()[fsid], members, NOW);
    assert_eq!(v.devices[2].outcome, Outcome::NeverRun);
    assert!(!v.devices[2].complete_pass);
    assert_eq!(v.devices[0].outcome, Outcome::Finished);
}

#[test]
fn a_real_file_read_against_the_wrong_filesystem_is_unknown_everywhere() {
    let fsid = "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01";
    let text = fs::read_to_string(host_dir().join(format!("scrub.status.{fsid}"))).unwrap();
    let other = "0a1b2c09-4e5f-4a6b-8c7d-9e8f0a1b2c09";
    let v = common::verdict(
        other,
        &text,
        1,
        vec![common::member(1, Liveness::NotRunning)],
        NOW,
    );
    assert!(matches!(v.devices[0].outcome, Outcome::Unknown(_)));
}

/// Single real state-file records (`tests/fixtures/text/`).
#[test]
fn real_records_map_to_their_outcomes() {
    let text = |n: &str| {
        fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/text")
                .join(n),
        )
        .unwrap()
    };
    let outcome = |file: &str, fsid: &str| {
        let t = text(file);
        let recs = parse_state_file(&t, fsid).unwrap();
        let v = common::verdict(
            fsid,
            &t,
            1_792_000_000,
            recs.iter()
                .map(|r| common::member(r.devid, Liveness::NotRunning))
                .collect(),
            NOW,
        );
        v.devices.iter().map(|d| d.outcome).collect::<Vec<_>>()
    };
    assert_eq!(
        outcome("real-finished.txt", "0a1b2c06-4e5f-4a6b-8c7d-9e8f0a1b2c06"),
        [Outcome::Finished]
    );
    assert_eq!(
        outcome(
            "real-raid1-finished.txt",
            "0a1b2c09-4e5f-4a6b-8c7d-9e8f0a1b2c09"
        ),
        [Outcome::Finished, Outcome::Finished]
    );
    assert_eq!(
        outcome("real-canceled.txt", "0a1b2c05-4e5f-4a6b-8c7d-9e8f0a1b2c05"),
        [Outcome::Canceled]
    );
    assert_eq!(
        outcome("real-no-csum.txt", "0a1b2c0b-4e5f-4a6b-8c7d-9e8f0a1b2c0b"),
        [Outcome::Finished]
    );
    // canceled:0|finished:0 is Interrupted when nothing is running.
    assert_eq!(
        outcome(
            "real-aborted-super.txt",
            "0a1b2c06-4e5f-4a6b-8c7d-9e8f0a1b2c06"
        ),
        [Outcome::Interrupted]
    );
}

/// Schema v1 golden: the exact JSON the CLI prints for a real resumed-within-72h filesystem. A change here is a
/// schema change and must bump `schema_version` only if it is incompatible. Regenerate: `BSV_REGEN_FIXTURES=1`.
#[test]
fn schema_v1_golden_json() {
    let golden =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/golden/0a1b2c09.json");
    let mut v = serde_json::to_value(read("0a1b2c09-4e5f-4a6b-8c7d-9e8f0a1b2c09")).unwrap();
    v["reader_version"] = serde_json::json!("<crate version>"); // the golden pins the schema, not the release
    let json = format!("{}\n", serde_json::to_string_pretty(&v).unwrap());
    if std::env::var_os("BSV_REGEN_FIXTURES").is_some() {
        fs::create_dir_all(golden.parent().unwrap()).unwrap();
        fs::write(&golden, &json).unwrap();
    }
    assert_eq!(fs::read_to_string(&golden).unwrap(), json);
}
