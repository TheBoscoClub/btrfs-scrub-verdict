//! Timestamps: Unix seconds plus an ISO-8601 rendering with an explicit offset.
//!
//! The rendering is always UTC (`+00:00`). The reader never consults the host's time zone, so the same state file
//! renders identically everywhere (local-time text can never be mistaken for UTC).
#![forbid(unsafe_code)]

use serde::Serialize;

/// A point in time as the state file stores it (Unix seconds) with its ISO-8601 form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Timestamp {
    pub unix: u64,
    pub iso: String,
}

impl Timestamp {
    #[must_use]
    pub fn new(unix: u64) -> Self {
        Self {
            unix,
            iso: format_iso_utc(unix),
        }
    }
}

/// Convert days since 1970-01-01 to a proleptic Gregorian (year, month, day).
/// Howard Hinnant's `civil_from_days`; every constant is part of the 400-year cycle.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], March-based month
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        year,
        u32::try_from(month).expect("month is 1..=12 by construction"),
        u32::try_from(day).expect("day is 1..=31 by construction"),
    )
}

/// `YYYY-MM-DDTHH:MM:SS+00:00` for a Unix time.
///
/// # Panics
/// Never: `u64::MAX / 86400` fits an `i64`, and the calendar fields are in range by construction.
#[must_use]
pub fn format_iso_utc(unix: u64) -> String {
    let days = i64::try_from(unix / 86_400).expect("u64 / 86400 always fits i64");
    let secs = unix % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00",
        secs / 3_600,
        (secs / 60) % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_day_for_130_years_matches_the_oracle() {
        let (mut y, mut m, mut d) = (1970_i64, 1_u32, 1_u32);
        let mut n = 0_u64;
        // Independent oracle: walk the calendar one day at a time with the textbook leap rule.
        while y < 2100 {
            assert_eq!(
                civil_from_days(i64::try_from(n).unwrap()),
                (y, m, d),
                "day {n}"
            );
            n += 1;
            let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
            let dim = match m {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                _ if leap => 29,
                _ => 28,
            };
            d += 1;
            if d > dim {
                d = 1;
                m += 1;
                if m > 12 {
                    m = 1;
                    y += 1;
                }
            }
        }
    }

    #[test]
    fn known_instants_match_gnu_date() {
        // Each value checked with `date -u -d @N '+%Y-%m-%dT%H:%M:%S+00:00'`.
        let table = [
            (0_u64, "1970-01-01T00:00:00+00:00"),
            (86_399, "1970-01-01T23:59:59+00:00"),
            (951_782_400, "2000-02-29T00:00:00+00:00"),
            (1_760_367_031, "2025-10-13T14:50:31+00:00"),
            (1_792_411_874, "2026-10-19T12:11:14+00:00"),
            (4_102_444_799, "2099-12-31T23:59:59+00:00"),
        ];
        for (unix, iso) in table {
            assert_eq!(format_iso_utc(unix), iso);
        }
    }

    #[test]
    fn minute_and_second_fields_are_not_swapped() {
        // 01:02:03 on the epoch day distinguishes hour, minute and second.
        assert_eq!(
            format_iso_utc(3_600 + 2 * 60 + 3),
            "1970-01-01T01:02:03+00:00"
        );
    }

    #[test]
    fn timestamp_pairs_unix_with_iso() {
        let t = Timestamp::new(86_400);
        assert_eq!(t.unix, 86_400);
        assert_eq!(t.iso, "1970-01-02T00:00:00+00:00");
    }
}
