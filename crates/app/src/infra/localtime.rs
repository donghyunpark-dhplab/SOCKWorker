//! Local-time formatting (ARCHITECTURE §11.2). The OS conversion lives in `ffi.rs`; without one
//! the time is UTC.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::ffi::{self, Civil};

const SECS_PER_DAY: i64 = 86_400;

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
pub(crate) fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (i64::from(month) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`]: (year, month, day).
pub(crate) fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year as i32, month, day)
}

fn civil_from_secs(secs: i64) -> Civil {
    let days = secs.div_euclid(SECS_PER_DAY);
    let sod = secs.rem_euclid(SECS_PER_DAY) as u32;
    let (year, month, day) = civil_from_days(days);
    Civil {
        year,
        month,
        day,
        hour: sod / 3600,
        minute: sod % 3600 / 60,
        second: sod % 60,
    }
}

fn secs_from_civil(c: Civil) -> i64 {
    days_from_civil(c.year, c.month, c.day) * SECS_PER_DAY
        + i64::from(c.hour) * 3600
        + i64::from(c.minute) * 60
        + i64::from(c.second)
}

/// (whole seconds since the epoch rounded down, milliseconds of the second).
fn split(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_millis()),
        Err(e) => {
            let d: Duration = e.duration();
            let nanos = d.subsec_nanos();
            if nanos == 0 {
                (-(d.as_secs() as i64), 0)
            } else {
                (
                    -(d.as_secs() as i64) - 1,
                    (1_000_000_000 - nanos) / 1_000_000,
                )
            }
        }
    }
}

/// A moment in local time.
struct Local {
    civil: Civil,
    millis: u32,
    /// Local minus UTC, in seconds.
    offset_secs: i32,
}

/// Breaks `t` down with `convert` (UTC → local). Falls back to UTC when it returns `None`.
fn breakdown(t: SystemTime, convert: impl FnOnce(i64, Civil) -> Option<Civil>) -> Local {
    let (secs, millis) = split(t);
    let utc = civil_from_secs(secs);
    match convert(secs, utc) {
        Some(civil) => {
            let offset_secs = (secs_from_civil(civil) - secs) as i32;
            Local {
                civil,
                millis,
                offset_secs,
            }
        }
        None => Local {
            civil: utc,
            millis,
            offset_secs: 0,
        },
    }
}

fn local(t: SystemTime) -> Local {
    breakdown(t, ffi::utc_to_local)
}

fn fmt_time(l: &Local) -> String {
    let c = l.civil;
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        c.hour, c.minute, c.second, l.millis
    )
}

fn fmt_iso(l: &Local) -> String {
    let c = l.civil;
    let sign = if l.offset_secs < 0 { '-' } else { '+' };
    let off = l.offset_secs.unsigned_abs();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}{}{:02}:{:02}",
        c.year,
        c.month,
        c.day,
        c.hour,
        c.minute,
        c.second,
        l.millis,
        sign,
        off / 3600,
        off % 3600 / 60
    )
}

fn fmt_stamp(l: &Local) -> String {
    let c = l.civil;
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        c.year, c.month, c.day, c.hour, c.minute, c.second
    )
}

/// "10:21:03.120" (local).
pub fn format_time(t: SystemTime) -> String {
    fmt_time(&local(t))
}

/// "2026-12-03T10:21:03.120+09:00".
pub fn format_iso(t: SystemTime) -> String {
    fmt_iso(&local(t))
}

/// "20261203-102103".
pub fn stamp_for_file(t: SystemTime) -> String {
    fmt_stamp(&local(t))
}

/// "2026-12-03" (local date), used in the diagnostic log file name.
pub(crate) fn format_date(t: SystemTime) -> String {
    let c = local(t).civil;
    format!("{:04}-{:02}-{:02}", c.year, c.month, c.day)
}

/// Days since 1970-01-01 of the local date of `t`.
pub(crate) fn local_days(t: SystemTime) -> i64 {
    let c = local(t).civil;
    days_from_civil(c.year, c.month, c.day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64, millis: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, millis * 1_000_000)
    }

    /// 2026-12-03T01:21:03Z.
    const SAMPLE: u64 = 1_796_260_863;

    fn kst(t: SystemTime) -> Local {
        // Fixed +09:00 without asking the OS.
        breakdown(t, |secs, _| Some(civil_from_secs(secs + 9 * 3600)))
    }

    #[test]
    fn civil_days_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        for days in (-800_000..800_000).step_by(37) {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn sample_is_the_expected_utc_instant() {
        assert_eq!(
            civil_from_secs(SAMPLE as i64),
            Civil {
                year: 2026,
                month: 12,
                day: 3,
                hour: 1,
                minute: 21,
                second: 3
            }
        );
    }

    #[test]
    fn formats_in_a_fixed_zone() {
        let l = kst(at(SAMPLE, 120));
        assert_eq!(fmt_time(&l), "10:21:03.120");
        assert_eq!(fmt_iso(&l), "2026-12-03T10:21:03.120+09:00");
        assert_eq!(fmt_stamp(&l), "20261203-102103");
    }

    #[test]
    fn negative_offsets_and_half_hours() {
        let l = breakdown(at(SAMPLE, 5), |secs, _| {
            Some(civil_from_secs(secs - (3 * 3600 + 1800)))
        });
        assert_eq!(fmt_iso(&l), "2026-12-02T21:51:03.005-03:30");
    }

    #[test]
    fn falls_back_to_utc() {
        let l = breakdown(at(SAMPLE, 999), |_, _| None);
        assert_eq!(fmt_iso(&l), "2026-12-03T01:21:03.999+00:00");
    }

    #[test]
    fn before_the_epoch() {
        // 0.25 s before the epoch is 1969-12-31T23:59:59.750Z.
        let t = UNIX_EPOCH - Duration::from_millis(250);
        let l = breakdown(t, |_, _| None);
        assert_eq!(fmt_iso(&l), "1969-12-31T23:59:59.750+00:00");
    }

    #[test]
    fn real_zone_is_consistent() {
        let t = at(SAMPLE, 120);
        let l = local(t);
        assert_eq!(l.offset_secs % 900, 0, "offset {}", l.offset_secs);
        assert!(l.offset_secs.abs() <= 14 * 3600);
        let s = format_iso(t);
        assert_eq!(s.len(), "2026-12-03T10:21:03.120+09:00".len());
        assert!(format_time(t).ends_with(".120"));
        assert_eq!(stamp_for_file(t).len(), 15);
        assert_eq!(format_date(t), s[..10]);
        assert_eq!(
            local_days(t),
            days_from_civil(l.civil.year, l.civil.month, l.civil.day)
        );
    }
}
