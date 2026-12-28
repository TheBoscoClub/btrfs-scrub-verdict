//! Pure parser for `/var/lib/btrfs/scrub.status.<fsuuid>` (btrfs-progs v7.1 `cmds/scrub.c`).
//!
//! Write path being read (line numbers are v7.1): the file is written whole to a temp file and renamed
//! (`scrub_write_progress`, 917-925), so a reader sees the old file or the new one, never half of one. Each record is
//! `<fsid>:<devid>` followed by `|key:value` for the 19 keys in `scrub_write_file` (848-871), then `\n`. A reader
//! therefore treats a final line with no `\n` as truncation.
#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::model::{Counters, UnknownReason};

/// First line of every version-1 file (`SCRUB_FILE_VERSION_PREFIX ":" SCRUB_FILE_VERSION`).
const HEADER_PREFIX: &str = "scrub status:";

/// One device's raw record, exactly as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub devid: u64,
    pub counters: Counters,
    pub last_physical: u64,
    /// Original start, carried through any number of resumes (`scrub_resumed_stats`, 822-823).
    pub t_start: u64,
    /// Start of the latest resumed segment; 0 when never resumed.
    pub t_resumed: u64,
    /// Sum of all segments' durations.
    pub duration: u64,
    pub canceled: bool,
    pub finished: bool,
    /// Keys beyond the 19 this reader knows, sorted (a newer progs may add counters).
    pub unknown_keys: Vec<String>,
}

/// Why a state file was refused. The whole file is refused: a file that is wrong in one place is not trusted in another.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// Header absent, or the text ends without a final newline.
    Truncated,
    /// The header names a version other than `1`.
    BadVersion(String),
    /// Something on `line` (1-based) does not parse.
    Malformed { line: usize, what: &'static str },
    /// Line `line` belongs to a different filesystem.
    UuidMismatch { line: usize },
    /// The same devid appears twice.
    DuplicateDevid { devid: u64 },
}

impl ParseError {
    /// The [`UnknownReason`] every device of the filesystem receives.
    #[must_use]
    pub fn reason(&self) -> UnknownReason {
        match self {
            Self::Truncated | Self::Malformed { .. } => UnknownReason::MalformedStateFile,
            Self::BadVersion(_) => UnknownReason::BadVersion,
            Self::UuidMismatch { .. } => UnknownReason::UuidMismatch,
            Self::DuplicateDevid { .. } => UnknownReason::DuplicateDevid,
        }
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "state file is truncated"),
            Self::BadVersion(v) => write!(f, "unsupported state file version {v:?}"),
            Self::Malformed { line, what } => write!(f, "line {line}: {what}"),
            Self::UuidMismatch { line } => {
                write!(f, "line {line}: filesystem UUID does not match the mount")
            }
            Self::DuplicateDevid { devid } => write!(f, "devid {devid} appears more than once"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Strict decimal: ASCII digits only. (`u64::from_str` would accept a leading `+`.)
fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Key/value pairs of one record line, rejecting duplicates and non-numeric values.
struct Fields {
    pairs: Vec<(String, u64)>,
}

impl Fields {
    fn take(&mut self, key: &'static str, line: usize) -> Result<u64, ParseError> {
        let pos = self
            .pairs
            .iter()
            .position(|(k, _)| k == key)
            .ok_or(ParseError::Malformed {
                line,
                what: "required key is missing",
            })?;
        Ok(self.pairs.swap_remove(pos).1)
    }

    fn flag(&mut self, key: &'static str, line: usize) -> Result<bool, ParseError> {
        match self.take(key, line)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ParseError::Malformed {
                line,
                what: "flag is neither 0 nor 1",
            }),
        }
    }
}

fn parse_line(raw: &str, fsid: &str, line: usize) -> Result<DeviceRecord, ParseError> {
    let mut parts = raw.split('|');
    let head = parts.next().unwrap_or("");
    let (uuid, devid) = head.split_once(':').ok_or(ParseError::Malformed {
        line,
        what: "record does not start with <fsid>:<devid>",
    })?;
    if !uuid.eq_ignore_ascii_case(fsid) {
        return Err(ParseError::UuidMismatch { line });
    }
    let devid = parse_u64(devid).ok_or(ParseError::Malformed {
        line,
        what: "devid is not a number",
    })?;
    let mut fields = Fields { pairs: Vec::new() };
    for part in parts {
        let (k, v) = part.split_once(':').ok_or(ParseError::Malformed {
            line,
            what: "field is not key:value",
        })?;
        let v = parse_u64(v).ok_or(ParseError::Malformed {
            line,
            what: "value is not a non-negative integer",
        })?;
        if k.is_empty() || fields.pairs.iter().any(|(have, _)| have == k) {
            return Err(ParseError::Malformed {
                line,
                what: "empty or duplicated key",
            });
        }
        fields.pairs.push((k.to_owned(), v));
    }
    // Order of take() is irrelevant; unknown extra keys are tolerated (a newer progs may add counters).
    let counters = Counters {
        read_errors: fields.take("read_errors", line)?,
        csum_errors: fields.take("csum_errors", line)?,
        verify_errors: fields.take("verify_errors", line)?,
        super_errors: fields.take("super_errors", line)?,
        malloc_errors: fields.take("malloc_errors", line)?,
        uncorrectable_errors: fields.take("uncorrectable_errors", line)?,
        corrected_errors: fields.take("corrected_errors", line)?,
        no_csum: fields.take("no_csum", line)?,
        csum_discards: fields.take("csum_discards", line)?,
        data_extents_scrubbed: fields.take("data_extents_scrubbed", line)?,
        tree_extents_scrubbed: fields.take("tree_extents_scrubbed", line)?,
        data_bytes_scrubbed: fields.take("data_bytes_scrubbed", line)?,
        tree_bytes_scrubbed: fields.take("tree_bytes_scrubbed", line)?,
    };
    let last_physical = fields.take("last_physical", line)?;
    let t_start = fields.take("t_start", line)?;
    let t_resumed = fields.take("t_resumed", line)?;
    let duration = fields.take("duration", line)?;
    let canceled = fields.flag("canceled", line)?;
    let finished = fields.flag("finished", line)?;
    // Whatever was not taken is a key this reader does not know.
    let mut unknown_keys: Vec<String> = fields.pairs.into_iter().map(|(k, _)| k).collect();
    unknown_keys.sort();
    Ok(DeviceRecord {
        devid,
        counters,
        last_physical,
        t_start,
        t_resumed,
        duration,
        canceled,
        finished,
        unknown_keys,
    })
}

/// Parse a whole state file for filesystem `fsid` (lowercase hyphenated UUID).
///
/// # Errors
/// Any irregularity refuses the whole file; see [`ParseError`].
pub fn parse_state_file(text: &str, fsid: &str) -> Result<Vec<DeviceRecord>, ParseError> {
    let mut lines = text.split_inclusive('\n');
    let header = lines.next().ok_or(ParseError::Truncated)?;
    let header = header.strip_suffix('\n').ok_or(ParseError::Truncated)?;
    let version = header
        .strip_prefix(HEADER_PREFIX)
        .ok_or(ParseError::Malformed {
            line: 1,
            what: "first line is not the scrub status header",
        })?;
    if version != "1" {
        return Err(ParseError::BadVersion(version.to_owned()));
    }
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    for (idx, raw) in lines.enumerate() {
        let line = idx + 2;
        let raw = raw.strip_suffix('\n').ok_or(ParseError::Truncated)?;
        let record = parse_line(raw, fsid, line)?;
        if !seen.insert(record.devid) {
            return Err(ParseError::DuplicateDevid {
                devid: record.devid,
            });
        }
        records.push(record);
    }
    Ok(records)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const FSID: &str = "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01";

    /// A line in progs' exact key order (`scrub_write_file`, 848-871), counters distinct so a swap is visible.
    pub(crate) fn line(
        devid: u64,
        t_start: u64,
        t_resumed: u64,
        duration: u64,
        canceled: u8,
        finished: u8,
    ) -> String {
        format!(
            "{FSID}:{devid}|data_extents_scrubbed:11|tree_extents_scrubbed:12|data_bytes_scrubbed:13|\
tree_bytes_scrubbed:14|read_errors:1|csum_errors:2|verify_errors:3|no_csum:15|csum_discards:16|super_errors:4|\
malloc_errors:5|uncorrectable_errors:6|corrected_errors:7|last_physical:99|t_start:{t_start}|t_resumed:{t_resumed}|\
duration:{duration}|canceled:{canceled}|finished:{finished}\n"
        )
    }

    fn file(lines: &[String]) -> String {
        format!("scrub status:1\n{}", lines.concat())
    }

    #[test]
    fn parses_every_field_into_its_own_slot() {
        let recs = parse_state_file(&file(&[line(3, 1000, 2000, 300, 1, 1)]), FSID).unwrap();
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!(
            (r.devid, r.t_start, r.t_resumed, r.duration),
            (3, 1000, 2000, 300)
        );
        assert_eq!((r.canceled, r.finished), (true, true));
        assert_eq!(r.last_physical, 99);
        let c = &r.counters;
        assert_eq!(
            [
                c.read_errors,
                c.csum_errors,
                c.verify_errors,
                c.super_errors,
                c.malloc_errors,
                c.uncorrectable_errors,
                c.corrected_errors
            ],
            [1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(
            [
                c.data_extents_scrubbed,
                c.tree_extents_scrubbed,
                c.data_bytes_scrubbed,
                c.tree_bytes_scrubbed,
                c.no_csum,
                c.csum_discards
            ],
            [11, 12, 13, 14, 15, 16]
        );
    }

    #[test]
    fn flag_combinations_are_read_independently() {
        for (cx, fi) in [(0_u8, 0_u8), (0, 1), (1, 0), (1, 1)] {
            let r = &parse_state_file(&file(&[line(1, 1, 0, 1, cx, fi)]), FSID).unwrap()[0];
            assert_eq!((r.canceled, r.finished), (cx == 1, fi == 1));
        }
    }

    #[test]
    fn header_only_file_is_valid_and_empty() {
        assert_eq!(parse_state_file("scrub status:1\n", FSID).unwrap(), vec![]);
    }

    #[test]
    fn empty_text_is_truncated() {
        assert_eq!(parse_state_file("", FSID), Err(ParseError::Truncated));
    }

    #[test]
    fn header_without_newline_is_truncated() {
        assert_eq!(
            parse_state_file("scrub status:1", FSID),
            Err(ParseError::Truncated)
        );
    }

    #[test]
    fn last_line_without_newline_is_truncated() {
        let mut text = file(&[line(1, 1, 0, 1, 0, 1)]);
        text.pop();
        assert_eq!(parse_state_file(&text, FSID), Err(ParseError::Truncated));
    }

    #[test]
    fn cut_mid_field_is_refused() {
        let full = file(&[line(1, 1, 0, 1, 0, 1)]);
        for cut in [30, 80, 200, full.len() - 12, full.len() - 3] {
            assert!(
                parse_state_file(&full[..cut], FSID).is_err(),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn version_other_than_one_is_refused() {
        let e = parse_state_file("scrub status:2\n", FSID).unwrap_err();
        assert_eq!(e, ParseError::BadVersion("2".into()));
        assert_eq!(e.reason(), UnknownReason::BadVersion);
        assert!(parse_state_file("scrub status:\n", FSID).is_err());
    }

    #[test]
    fn foreign_first_line_is_malformed() {
        let e = parse_state_file("something else:1\n", FSID).unwrap_err();
        assert!(matches!(e, ParseError::Malformed { line: 1, .. }));
        assert_eq!(e.reason(), UnknownReason::MalformedStateFile);
    }

    #[test]
    fn duplicated_devid_is_refused() {
        let e = parse_state_file(
            &file(&[line(2, 1, 0, 1, 0, 1), line(2, 1, 0, 1, 0, 1)]),
            FSID,
        )
        .unwrap_err();
        assert_eq!(e, ParseError::DuplicateDevid { devid: 2 });
        assert_eq!(e.reason(), UnknownReason::DuplicateDevid);
    }

    #[test]
    fn wrong_uuid_is_refused_with_its_line_number() {
        let other = "11111111-2222-3333-4444-555555555555";
        let bad = line(2, 1, 0, 1, 0, 1).replace(FSID, other);
        let e = parse_state_file(&file(&[line(1, 1, 0, 1, 0, 1), bad]), FSID).unwrap_err();
        assert_eq!(e, ParseError::UuidMismatch { line: 3 });
        assert_eq!(e.reason(), UnknownReason::UuidMismatch);
    }

    #[test]
    fn uuid_comparison_ignores_case_only() {
        let upper = line(1, 1, 0, 1, 0, 1).replace(FSID, &FSID.to_uppercase());
        assert!(parse_state_file(&file(&[upper]), FSID).is_ok());
    }

    #[test]
    fn non_numeric_counter_is_refused() {
        for bad in [
            "read_errors:x",
            "read_errors:",
            "read_errors:-1",
            "read_errors:+1",
            "read_errors:1.5",
        ] {
            let l = line(1, 1, 0, 1, 0, 1).replace("read_errors:1", bad);
            assert!(parse_state_file(&file(&[l]), FSID).is_err(), "{bad}");
        }
    }

    #[test]
    fn overflowing_counter_is_refused() {
        let l = line(1, 1, 0, 1, 0, 1).replace("read_errors:1", "read_errors:18446744073709551616");
        assert!(parse_state_file(&file(&[l]), FSID).is_err());
        let ok =
            line(1, 1, 0, 1, 0, 1).replace("read_errors:1", "read_errors:18446744073709551615");
        assert_eq!(
            parse_state_file(&file(&[ok]), FSID).unwrap()[0]
                .counters
                .read_errors,
            u64::MAX
        );
    }

    #[test]
    fn missing_required_key_is_refused_for_each_key() {
        let keys = [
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
            "last_physical",
            "t_start",
            "t_resumed",
            "duration",
            "canceled",
            "finished",
        ];
        for k in keys {
            let full = line(1, 1, 0, 1, 0, 1);
            let stripped: Vec<&str> = full
                .trim_end()
                .split('|')
                .filter(|p| !p.starts_with(&format!("{k}:")))
                .collect();
            assert_eq!(stripped.len(), 19, "{k} was present exactly once");
            let l = format!("{}\n", stripped.join("|"));
            let e = parse_state_file(&file(&[l]), FSID).unwrap_err();
            assert!(matches!(e, ParseError::Malformed { .. }), "{k}: {e:?}");
        }
    }

    #[test]
    fn duplicate_key_and_empty_key_are_refused() {
        let l = line(1, 1, 0, 1, 0, 1).replace("|t_start:1|", "|t_start:1|t_start:2|");
        assert!(parse_state_file(&file(&[l]), FSID).is_err());
        let l = line(1, 1, 0, 1, 0, 1).replace("|t_start:1|", "|t_start:1|:5|");
        assert!(parse_state_file(&file(&[l]), FSID).is_err());
    }

    #[test]
    fn flag_other_than_zero_or_one_is_refused() {
        let l = line(1, 1, 0, 1, 0, 1).replace("finished:1", "finished:2");
        assert!(parse_state_file(&file(&[l]), FSID).is_err());
        let l = line(1, 1, 0, 1, 0, 1).replace("canceled:0", "canceled:2");
        assert!(parse_state_file(&file(&[l]), FSID).is_err());
    }

    #[test]
    fn unknown_extra_keys_are_tolerated_and_reported_sorted() {
        let l =
            line(1, 1, 0, 1, 0, 1).replace("|finished:1", "|zeta:9|future_counter:9|finished:1");
        let recs = parse_state_file(&file(&[l]), FSID).unwrap();
        assert_eq!(recs[0].unknown_keys, ["future_counter", "zeta"]);
        assert_eq!(recs[0].devid, 1);
        let plain = parse_state_file(&file(&[line(1, 1, 0, 1, 0, 1)]), FSID).unwrap();
        assert_eq!(plain[0].unknown_keys, Vec::<String>::new());
    }

    #[test]
    fn malformed_head_and_field_shapes_are_refused() {
        assert!(parse_state_file("scrub status:1\nnonsense\n", FSID).is_err());
        assert!(parse_state_file("scrub status:1\n\n", FSID).is_err());
        let l = line(1, 1, 0, 1, 0, 1).replace(&format!("{FSID}:1|"), &format!("{FSID}:x|"));
        assert!(parse_state_file(&file(&[l]), FSID).is_err());
        let l = line(1, 1, 0, 1, 0, 1).replace("|t_start:1|", "|t_start1|");
        assert!(parse_state_file(&file(&[l]), FSID).is_err());
    }

    #[test]
    fn multiple_devices_keep_file_order() {
        let recs = parse_state_file(
            &file(&[line(4, 1, 0, 1, 0, 1), line(2, 1, 0, 1, 0, 1)]),
            FSID,
        )
        .unwrap();
        assert_eq!(recs.iter().map(|r| r.devid).collect::<Vec<_>>(), [4, 2]);
    }

    #[test]
    fn error_text_names_the_line() {
        let e = ParseError::Malformed { line: 7, what: "x" };
        assert_eq!(e.to_string(), "line 7: x");
        assert_eq!(ParseError::Truncated.to_string(), "state file is truncated");
    }
}
