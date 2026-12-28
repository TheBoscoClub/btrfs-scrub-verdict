//! The device ledger: `/var/lib/btrfs-scrub-verdict/<fsuuid>.ledger` (root, 0600), the reader's only write.
//!
//! One line per *change*: `devid TAB hw_identity TAB dev_uuid TAB t_start|none|unreadable TAB wall_time TAB boot_id`.
//! `t_start` is what the state file held for that devid at that moment (`none` = a readable file without a record,
//! `unreadable` = the file could not be read); the attribution rule reads it and the APPEND ORDER, never
//! the wall time or boot id (those are for people). A line is appended only when identity, device UUID or `t_start`
//! changed since the devid's previous line.
//!
//! The file is always rewritten whole (temp file, fsync, rename, fsync of the directory) under an exclusive lock, so a
//! power cut leaves the old ledger or the new one, never a torn line. It is pruned to the newest [`MAX_LINES`] lines,
//! except that the trailing run of lines each devid's current attribution rests on is never pruned. A corrupt ledger
//! is set aside as `<fsuuid>.ledger.corrupt-<n>` and a fresh one started: records then read `Unattributed` (fail safe)
//! instead of wedging every scrub.
#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::attribution::{LedgerView, Observation, StartSeen};
use crate::ioctl;
use crate::model::HwIdentity;

/// Newest lines kept per filesystem.
pub const MAX_LINES: usize = 1_000;

/// Why a ledger could not be read, parsed or written.
#[derive(Debug)]
#[non_exhaustive]
pub enum LedgerError {
    Io(io::Error),
    /// Line `line` (1-based) is not a valid observation.
    Corrupt {
        line: usize,
    },
    /// The filesystem UUID is not UUID-shaped, so it must not become a path component.
    BadFsid,
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "ledger I/O: {e}"),
            Self::Corrupt { line } => write!(f, "ledger line {line} is corrupt"),
            Self::BadFsid => write!(f, "filesystem UUID is not UUID-shaped"),
        }
    }
}

impl std::error::Error for LedgerError {}

impl From<io::Error> for LedgerError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Replace every character outside `[A-Za-z0-9._:/+=,@#-]` with `_`, so a token can never contain a field separator.
#[must_use]
pub fn sanitize_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._:/+=,@#-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// 8-4-4-4-12 hex, as the kernel prints a filesystem UUID.
#[must_use]
pub fn is_uuid_shaped(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    groups.len() == 5
        && groups
            .iter()
            .zip(lens)
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[must_use]
pub fn ledger_path(dir: &Path, fsid: &str) -> PathBuf {
    dir.join(format!("{fsid}.ledger"))
}

#[must_use]
pub fn format_line(o: &Observation) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\n",
        o.devid,
        sanitize_token(o.hw_identity.as_str()),
        sanitize_token(&o.dev_uuid),
        match o.t_start {
            StartSeen::NoRecord => "none".to_owned(),
            StartSeen::Unreadable => "unreadable".to_owned(),
            StartSeen::At(t) => t.to_string(),
        },
        o.time,
        sanitize_token(&o.boot_id)
    )
}

fn parse_line(raw: &str, line: usize) -> Result<Observation, LedgerError> {
    let corrupt = || LedgerError::Corrupt { line };
    let f: Vec<&str> = raw.split('\t').collect();
    if f.len() != 6 || f[1..].iter().any(|s| s.is_empty()) {
        return Err(corrupt());
    }
    let num = |s: &str| -> Result<u64, LedgerError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(corrupt());
        }
        s.parse().map_err(|_| corrupt())
    };
    Ok(Observation {
        devid: num(f[0])?,
        hw_identity: if f[1] == "unknown" {
            HwIdentity::Unknown
        } else {
            HwIdentity::Known(f[1].to_owned())
        },
        dev_uuid: f[2].to_owned(),
        t_start: match f[3] {
            "none" => StartSeen::NoRecord,
            "unreadable" => StartSeen::Unreadable,
            n => StartSeen::At(num(n)?),
        },
        time: num(f[4])?,
        boot_id: f[5].to_owned(),
    })
}

/// Parse a whole ledger. A final line without a newline is corrupt (a torn append).
///
/// # Errors
/// [`LedgerError::Corrupt`] naming the first bad line.
pub fn parse_ledger(text: &str) -> Result<Vec<Observation>, LedgerError> {
    text.split_inclusive('\n')
        .enumerate()
        .map(|(i, raw)| {
            let body = raw
                .strip_suffix('\n')
                .ok_or(LedgerError::Corrupt { line: i + 1 })?;
            parse_line(body, i + 1)
        })
        .collect()
}

/// Read the ledger for the attribution rule. A missing file is an empty ledger; anything else wrong is `Unreadable`.
#[must_use]
pub fn read_ledger(path: &Path) -> LedgerView {
    match fs::read_to_string(path) {
        Ok(text) => parse_ledger(&text).map_or(LedgerView::Unreadable, LedgerView::Readable),
        Err(e) if e.kind() == io::ErrorKind::NotFound => LedgerView::Readable(Vec::new()),
        Err(_) => LedgerView::Unreadable,
    }
}

/// What one `observe` call did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserveReport {
    /// Lines appended (0 = every member already matched its newest line).
    pub written: usize,
    /// The ledger was cut back to [`MAX_LINES`] (protected lines excepted).
    pub pruned: bool,
    /// A corrupt ledger was renamed to this path and a fresh one started.
    pub set_aside: Option<PathBuf>,
}

/// One member as seen right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    pub devid: u64,
    pub hw_identity: HwIdentity,
    pub dev_uuid: String,
    /// What the state file shows for this devid right now.
    pub t_start: StartSeen,
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// Same slot contents: identity, device UUID (and `t_start` when `with_start`).
fn same_state(a: &Observation, b: &Observation, with_start: bool) -> bool {
    a.hw_identity == b.hw_identity
        && a.dev_uuid == b.dev_uuid
        && (!with_start || a.t_start == b.t_start)
}

/// Cut `lines` to `max`, oldest first, never removing a protected line: for each devid, the trailing run of lines that
/// show the same identity and device UUID as its newest line (the lines its current attribution rests on).
#[must_use]
pub fn prune(lines: Vec<Observation>, max: usize) -> Vec<Observation> {
    if lines.len() <= max {
        return lines;
    }
    let mut protected = vec![false; lines.len()];
    let mut devids: Vec<u64> = lines.iter().map(|o| o.devid).collect();
    devids.sort_unstable();
    devids.dedup();
    for d in devids {
        let idx: Vec<usize> = (0..lines.len()).filter(|&i| lines[i].devid == d).collect();
        let Some(&last) = idx.last() else { continue };
        let newest = &lines[last];
        let run_start = idx
            .iter()
            .rposition(|&i| !same_state(&lines[i], newest, false))
            .map_or(0, |p| p + 1);
        for &i in &idx[run_start..] {
            protected[i] = true;
        }
    }
    let mut excess = lines.len() - max;
    lines
        .into_iter()
        .zip(protected)
        .filter(|(_, keep)| {
            if *keep || excess == 0 {
                return true;
            }
            excess -= 1;
            false
        })
        .map(|(o, _)| o)
        .collect()
}

fn aside_path(dir: &Path, fsid: &str) -> io::Result<PathBuf> {
    (1..=1_000_u32)
        .map(|n| dir.join(format!("{fsid}.ledger.corrupt-{n}")))
        .find(|p| !p.exists())
        .ok_or_else(|| io::Error::other("a thousand corrupt ledgers are already set aside"))
}

/// Write `lines` as the whole ledger: temp file, fsync, rename, fsync the directory.
fn write_whole(dir: &Path, fsid: &str, lines: &[Observation]) -> io::Result<()> {
    let text: String = lines.iter().map(format_line).collect();
    let tmp = dir.join(format!("{fsid}.ledger.tmp"));
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, ledger_path(dir, fsid))?;
    File::open(dir)?.sync_all()
}

/// Record what changed since the last observation.
///
/// # Errors
/// I/O failure or a non-UUID `fsid`. A corrupt existing ledger is NOT an error: it is set aside (see the report).
pub fn observe(
    dir: &Path,
    fsid: &str,
    sightings: &[Sighting],
    now: u64,
    boot_id: &str,
) -> Result<ObserveReport, LedgerError> {
    if !is_uuid_shaped(fsid) {
        return Err(LedgerError::BadFsid);
    }
    create_private_dir(dir)?;
    // The lock serialises the timer, a pre-scrub observation and the whole-file rewrite; a lost "different disk" line
    // would make the old disk's records look continuous.
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(dir.join(format!("{fsid}.ledger.lock")))?;
    ioctl::lock_exclusive(&lock)?;

    let path = ledger_path(dir, fsid);
    // Bytes, not a String: non-UTF-8 damage is corruption to set aside, not an I/O error that wedges observation.
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let parsed = String::from_utf8(bytes)
        .ok()
        .and_then(|text| parse_ledger(&text).ok());
    let (existing, set_aside) = if let Some(v) = parsed {
        (v, None)
    } else {
        let aside = aside_path(dir, fsid)?;
        fs::rename(&path, &aside)?;
        (Vec::new(), Some(aside))
    };

    let fresh: Vec<Observation> = sightings
        .iter()
        .map(|s| Observation {
            devid: s.devid,
            hw_identity: s.hw_identity.clone(),
            dev_uuid: s.dev_uuid.clone(),
            t_start: s.t_start,
            time: now,
            boot_id: boot_id.to_owned(),
        })
        .filter(|o| {
            let newest = existing.iter().rev().find(|e| e.devid == o.devid);
            !newest.is_some_and(|e| same_state(e, o, true))
        })
        .collect();
    if fresh.is_empty() {
        return Ok(ObserveReport {
            written: 0,
            pruned: false,
            set_aside,
        });
    }
    let written = fresh.len();
    let mut all = existing;
    all.extend(fresh);
    let before = all.len();
    let kept = prune(all, MAX_LINES);
    let pruned = kept.len() < before;
    write_whole(dir, fsid, &kept)?;
    Ok(ObserveReport {
        written,
        pruned,
        set_aside,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    const FS: &str = "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01";

    fn obs(devid: u64, hw: &str, t_start: Option<u64>) -> Observation {
        Observation {
            devid,
            hw_identity: if hw == "unknown" {
                HwIdentity::Unknown
            } else {
                HwIdentity::Known(hw.into())
            },
            dev_uuid: format!("uuid-{hw}"),
            t_start: t_start.into(),
            time: 7,
            boot_id: "boot-1".into(),
        }
    }

    fn sight(devid: u64, hw: &str, t_start: Option<u64>) -> Sighting {
        Sighting {
            devid,
            hw_identity: if hw == "unknown" {
                HwIdentity::Unknown
            } else {
                HwIdentity::Known(hw.into())
            },
            dev_uuid: format!("uuid-{hw}"),
            t_start: t_start.into(),
        }
    }

    fn all(dir: &Path) -> Vec<Observation> {
        match read_ledger(&ledger_path(dir, FS)) {
            LedgerView::Readable(v) => v,
            LedgerView::Unreadable => panic!("unreadable"),
        }
    }

    fn obs_at(dir: &Path, s: &[Sighting], t: u64) -> ObserveReport {
        observe(dir, FS, s, t, "boot-1").unwrap()
    }

    #[test]
    fn line_roundtrip_and_shape() {
        let o = obs(3, "wwn:0x5000", Some(1_790_000_000));
        let l = format_line(&o);
        assert_eq!(l, "3\twwn:0x5000\tuuid-wwn:0x5000\t1790000000\t7\tboot-1\n");
        assert_eq!(parse_ledger(&l).unwrap(), vec![o]);
        let none = obs(3, "A", None);
        assert!(format_line(&none).contains("\tnone\t"));
        assert_eq!(parse_ledger(&format_line(&none)).unwrap(), vec![none]);
    }

    #[test]
    fn unknown_identity_roundtrips_as_unknown() {
        let l = format_line(&obs(1, "unknown", None));
        assert_eq!(
            parse_ledger(&l).unwrap()[0].hw_identity,
            HwIdentity::Unknown
        );
    }

    #[test]
    fn sanitize_keeps_allowed_and_replaces_separators() {
        assert_eq!(sanitize_token("a b\tc\nd|e"), "a_b_c_d_e");
        assert_eq!(
            sanitize_token("wwn:0x5000/part-1_x.y+z=1,2@3#4"),
            "wwn:0x5000/part-1_x.y+z=1,2@3#4"
        );
        assert_eq!(sanitize_token("é"), "_");
    }

    #[test]
    fn corrupt_lines_are_refused_with_their_number() {
        let good = "1\ta\tu\tnone\t5\tb\n";
        for (text, line) in [
            (format!("{good}2\ta\tu\tnone\tx\tb\n"), 2),
            ("1\ta\tu\tnone\t5\tb".to_owned(), 1),
            ("1\ta\tu\t5\tb\n".to_owned(), 1),
            ("x\ta\tu\tnone\t5\tb\n".to_owned(), 1),
            ("1\t\tu\tnone\t5\tb\n".to_owned(), 1),
            ("1\ta\tu\tnone\t5\tb\textra\n".to_owned(), 1),
            ("+1\ta\tu\tnone\t5\tb\n".to_owned(), 1),
            ("1\ta\tu\tsoon\t5\tb\n".to_owned(), 1),
            ("1\ta\tu\t-3\t5\tb\n".to_owned(), 1),
        ] {
            assert!(
                matches!(parse_ledger(&text), Err(LedgerError::Corrupt { line: l }) if l == line),
                "{text:?}"
            );
        }
        assert_eq!(parse_ledger("").unwrap(), vec![]);
    }

    #[test]
    fn uuid_shape() {
        assert!(is_uuid_shaped(FS));
        for bad in [
            "",
            "../../etc/passwd",
            "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c0",
            "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01d",
            "0a1b2c01_4e5f_4a6b_8c7d_9e8f0a1b2c01",
            "zb66e847-4273-4e2a-ad53-b312b3b3ee6d",
        ] {
            assert!(!is_uuid_shaped(bad), "{bad}");
        }
    }

    #[test]
    fn missing_ledger_is_empty_not_unreadable() {
        let t = TempDir::new("l-missing");
        assert_eq!(
            read_ledger(&ledger_path(t.path(), FS)),
            LedgerView::Readable(vec![])
        );
    }

    #[test]
    fn corrupt_or_unreadable_ledger_is_unreadable_to_the_reader() {
        let t = TempDir::new("l-corrupt");
        let p = ledger_path(t.path(), FS);
        fs::write(&p, "garbage\n").unwrap();
        assert_eq!(read_ledger(&p), LedgerView::Unreadable);
        let d = TempDir::new("l-dir");
        let dp = ledger_path(d.path(), FS);
        fs::create_dir(&dp).unwrap();
        assert_eq!(read_ledger(&dp), LedgerView::Unreadable);
    }

    #[test]
    fn observe_appends_only_what_changed() {
        let t = TempDir::new("l-observe");
        let dir = t.path().join("state");
        let s = [sight(1, "A", None), sight(2, "B", None)];
        let r = obs_at(&dir, &s, 100);
        assert_eq!((r.written, r.pruned, r.set_aside.clone()), (2, false, None));
        // Same sighting an hour later: nothing recorded, file untouched.
        let before = fs::read_to_string(ledger_path(&dir, FS)).unwrap();
        assert_eq!(obs_at(&dir, &s, 3_700).written, 0);
        assert_eq!(fs::read_to_string(ledger_path(&dir, FS)).unwrap(), before);
        // Devid 2 gets a different disk, devid 1 gets a new t_start: both recorded; order is append order.
        let s2 = [sight(1, "A", Some(500)), sight(2, "C", None)];
        assert_eq!(obs_at(&dir, &s2, 7_300).written, 2);
        let got = all(&dir);
        assert_eq!(got.len(), 4);
        assert_eq!(
            (got[2].devid, got[2].t_start, got[2].time),
            (1, StartSeen::At(500), 7_300)
        );
        assert_eq!(
            (got[3].devid, got[3].hw_identity.clone()),
            (2, HwIdentity::Known("C".into()))
        );
    }

    #[test]
    fn a_changed_t_start_alone_is_recorded_and_a_changed_uuid_alone_too() {
        let t = TempDir::new("l-change");
        obs_at(t.path(), &[sight(1, "A", None)], 1);
        assert_eq!(obs_at(t.path(), &[sight(1, "A", Some(9))], 2).written, 1);
        let mut s = sight(1, "A", Some(9));
        s.dev_uuid = "other".into();
        assert_eq!(obs_at(t.path(), &[s], 3).written, 1);
        assert_eq!(all(t.path()).len(), 3);
    }

    #[test]
    fn swap_out_and_back_is_recorded_each_time() {
        let t = TempDir::new("l-swap");
        for (hw, time) in [("A", 1), ("B", 2), ("A", 3)] {
            assert_eq!(obs_at(t.path(), &[sight(1, hw, None)], time).written, 1);
        }
        assert_eq!(all(t.path()).len(), 3);
    }

    #[test]
    fn records_regardless_of_the_clock() {
        // No NTP gate: time 0 or far in the future is simply recorded (nothing reads it).
        let t = TempDir::new("l-clock");
        assert_eq!(obs_at(t.path(), &[sight(1, "A", None)], 0).written, 1);
        assert_eq!(
            obs_at(t.path(), &[sight(2, "B", None)], u64::MAX).written,
            1
        );
    }

    #[test]
    fn bad_fsid_is_refused_before_touching_the_disk() {
        let t = TempDir::new("l-fsid");
        let dir = t.path().join("state");
        assert!(matches!(
            observe(&dir, "../x", &[sight(1, "A", None)], 1, "b"),
            Err(LedgerError::BadFsid)
        ));
        assert!(!dir.exists());
    }

    #[test]
    fn files_are_private_and_no_temp_file_is_left() {
        let t = TempDir::new("l-mode");
        let dir = t.path().join("state");
        obs_at(&dir, &[sight(1, "A", None)], 1);
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&ledger_path(&dir, FS)), 0o600);
        assert!(!dir.join(format!("{FS}.ledger.tmp")).exists());
    }

    #[test]
    fn torn_ledger_is_set_aside_and_observation_still_succeeds() {
        let t = TempDir::new("l-torn");
        let p = ledger_path(t.path(), FS);
        let good = format_line(&obs(1, "A", None)) + &format_line(&obs(1, "A", Some(5)));
        let torn = format!("{good}1\tA\tuu");
        fs::write(&p, &torn).unwrap();
        let r = obs_at(t.path(), &[sight(1, "A", Some(5))], 9);
        let aside = r.set_aside.expect("the corrupt ledger is set aside");
        assert_eq!(aside, t.path().join(format!("{FS}.ledger.corrupt-1")));
        assert_eq!(
            fs::read_to_string(&aside).unwrap(),
            torn,
            "the corrupt copy is kept verbatim"
        );
        // A fresh ledger holds only what was just seen: the old history is gone, so the record is unattributed.
        assert_eq!(
            all(t.path()),
            vec![Observation {
                time: 9,
                ..obs(1, "A", Some(5))
            }]
        );
        // A second corruption gets the next free name.
        fs::write(&p, "junk\n").unwrap();
        let r = obs_at(t.path(), &[sight(1, "A", Some(6))], 10);
        assert_eq!(
            r.set_aside,
            Some(t.path().join(format!("{FS}.ledger.corrupt-2")))
        );
        assert!(aside.exists());
    }

    #[test]
    fn aside_names_are_bounded_and_skip_taken_ones() {
        let t = TempDir::new("l-aside");
        assert_eq!(
            aside_path(t.path(), FS).unwrap(),
            t.path().join(format!("{FS}.ledger.corrupt-1"))
        );
        fs::write(t.path().join(format!("{FS}.ledger.corrupt-1")), "").unwrap();
        fs::write(t.path().join(format!("{FS}.ledger.corrupt-2")), "").unwrap();
        assert_eq!(
            aside_path(t.path(), FS).unwrap(),
            t.path().join(format!("{FS}.ledger.corrupt-3"))
        );
    }

    #[test]
    fn non_utf8_damage_is_set_aside_too_not_an_io_error() {
        let t = TempDir::new("l-bytes");
        let p = ledger_path(t.path(), FS);
        let mut junk = format_line(&obs(1, "A", None)).into_bytes();
        junk.extend_from_slice(&[0xff, 0xfe, 0x00, b'\n']);
        fs::write(&p, &junk).unwrap();
        // The reader's view of it is Unreadable ...
        assert_eq!(read_ledger(&p), LedgerView::Unreadable);
        // ... and observation sets it aside, byte for byte, instead of exiting with an I/O error.
        let r = obs_at(t.path(), &[sight(1, "A", None)], 5);
        let aside = r.set_aside.expect("set aside");
        assert_eq!(fs::read(&aside).unwrap(), junk);
        assert_eq!(all(t.path()).len(), 1);
    }

    #[test]
    fn t_start_tokens_round_trip_and_a_readable_file_without_a_record_differs_from_an_unreadable_one()
     {
        let mut o = obs(1, "A", None);
        for (v, token) in [
            (StartSeen::NoRecord, "none"),
            (StartSeen::Unreadable, "unreadable"),
            (StartSeen::At(42), "42"),
        ] {
            o.t_start = v;
            let line = format_line(&o);
            assert!(line.contains(&format!("\t{token}\t")), "{line}");
            assert_eq!(parse_ledger(&line).unwrap()[0].t_start, v);
        }
        let t = TempDir::new("l-tok");
        assert_eq!(obs_at(t.path(), &[sight(1, "A", None)], 1).written, 1);
        let mut s = sight(1, "A", None);
        s.t_start = StartSeen::Unreadable;
        assert_eq!(
            obs_at(t.path(), &[s], 2).written,
            1,
            "none -> unreadable is a change"
        );
    }

    #[test]
    fn unreadable_but_writable_ledger_is_an_error_not_an_empty_ledger() {
        if ioctl::effective_uid() == 0 {
            eprintln!("skipped: running as root");
            return;
        }
        let t = TempDir::new("l-wo");
        let p = ledger_path(t.path(), FS);
        let content = format_line(&obs(1, "A", None));
        fs::write(&p, &content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o200)).unwrap();
        let r = observe(t.path(), FS, &[sight(1, "B", None)], 5, "b");
        assert!(matches!(r, Err(LedgerError::Io(_))), "{r:?}");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            content,
            "history untouched, not set aside"
        );
    }

    #[test]
    fn error_text_names_the_cause() {
        assert!(
            LedgerError::Io(io::Error::other("boom"))
                .to_string()
                .contains("boom")
        );
        assert!(LedgerError::Corrupt { line: 9 }.to_string().contains('9'));
        assert!(LedgerError::BadFsid.to_string().contains("UUID"));
    }

    // ---- pruning ---------------------------------------------------------------------------------------------

    fn n_lines(n: usize, devid: u64) -> Vec<Observation> {
        (0..n).map(|i| obs(devid, &format!("D{i}"), None)).collect()
    }

    #[test]
    fn prune_leaves_short_ledgers_alone() {
        let v = n_lines(5, 1);
        assert_eq!(prune(v.clone(), 5), v);
        assert_eq!(prune(v.clone(), 100), v);
    }

    #[test]
    fn prune_drops_the_oldest_unprotected_lines() {
        // Every line is a different disk, so only the newest (the current run) is protected.
        let v = n_lines(10, 1);
        let kept = prune(v.clone(), 4);
        assert_eq!(kept, v[6..].to_vec());
    }

    #[test]
    fn prune_never_removes_the_run_a_current_attribution_rests_on() {
        // devid 1: one stable disk with 6 lines (t_start changes). devid 2: churn of 10 other lines.
        let mut v: Vec<Observation> = (0..6).map(|i| obs(1, "A", Some(i))).collect();
        v.extend(n_lines(10, 2));
        let kept = prune(v.clone(), 8);
        assert_eq!(
            kept.iter().filter(|o| o.devid == 1).count(),
            6,
            "devid 1's whole stable run survives"
        );
        assert_eq!(
            kept.iter().filter(|o| o.devid == 2).count(),
            2,
            "devid 2 loses its oldest lines"
        );
        assert_eq!(kept.len(), 8);
        // Order is preserved.
        let order: Vec<u64> = kept.iter().map(|o| o.devid).collect();
        assert_eq!(order, [1, 1, 1, 1, 1, 1, 2, 2]);
    }

    #[test]
    fn prune_keeps_a_stable_runs_start_but_not_what_precedes_a_swap() {
        // devid 1: B (old disk) x3, then A x2. Only the A run is protected.
        let mut v: Vec<Observation> = (0..3).map(|i| obs(1, "B", Some(i))).collect();
        v.extend((0..2).map(|i| obs(1, "A", Some(i))));
        let kept = prune(v, 2);
        assert_eq!(kept.len(), 2);
        assert!(
            kept.iter()
                .all(|o| o.hw_identity == HwIdentity::Known("A".into()))
        );
    }

    #[test]
    fn prune_exceeds_the_cap_rather_than_drop_protected_lines() {
        let v: Vec<Observation> = (0..10).map(|i| obs(1, "A", Some(i))).collect();
        assert_eq!(prune(v.clone(), 3), v, "all ten are one protected run");
    }

    #[test]
    fn observe_prunes_a_long_ledger_to_the_newest_1000() {
        let t = TempDir::new("l-prune-long");
        let seed: String = n_lines(1_500, 1).iter().map(format_line).collect();
        fs::write(ledger_path(t.path(), FS), &seed).unwrap();
        let r = obs_at(t.path(), &[sight(1, "NEW", None)], 9_000);
        assert!(r.pruned);
        let text = fs::read_to_string(ledger_path(t.path(), FS)).unwrap();
        assert!(
            text.lines().next().unwrap().contains("\tD501\t"),
            "1501 lines cut to 1000 starts at the 502nd"
        );
        assert_eq!(text.lines().count(), MAX_LINES);
        assert!(text.lines().last().unwrap().contains("\tNEW\t"));
    }

    #[test]
    fn at_the_cap_exactly_nothing_is_pruned() {
        let t = TempDir::new("l-cap");
        let seed: String = n_lines(MAX_LINES - 1, 1).iter().map(format_line).collect();
        fs::write(ledger_path(t.path(), FS), &seed).unwrap();
        let r = obs_at(t.path(), &[sight(1, "NEW", None)], 5_000);
        assert!(!r.pruned);
        assert_eq!(
            fs::read_to_string(ledger_path(t.path(), FS))
                .unwrap()
                .lines()
                .count(),
            MAX_LINES
        );
    }
}
