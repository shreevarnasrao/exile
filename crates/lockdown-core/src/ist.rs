//! IST calendar (R13, R16, R25, R46). Fixed +05:30; never reads the PC time zone.

use crate::model::Millis;

const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;
const MINUTE_MS: i64 = 60_000;

/// Days since 1970-01-01 of a civil date (days_from_civil, proleptic Gregorian).
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = y as i64 - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day number since 1970-01-01 (civil_from_days).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((y + i64::from(m <= 2)) as i32, m as u32, d as u32)
}

/// Format an instant as IST for display (R13). `use_24h` picks `18:05` or `6:05 PM`.
pub fn format_ist(t: Millis, use_24h: bool) -> String {
    let (y, mo, d, _, tod) = ist_parts(t);
    let h = tod / HOUR_MS;
    let min = (tod % HOUR_MS) / MINUTE_MS;
    if use_24h {
        format!("{y:04}-{mo:02}-{d:02} {h:02}:{min:02}")
    } else {
        let (h12, half) = match h {
            0 => (12, "AM"),
            12 => (12, "PM"),
            hh if hh < 12 => (hh, "AM"),
            hh => (hh - 12, "PM"),
        };
        format!("{y:04}-{mo:02}-{d:02} {h12}:{min:02} {half}")
    }
}

/// IST calendar parts of an instant: (year, month 1-12, day 1-31, weekday 0=Mon, ms since IST midnight).
pub fn ist_parts(t: Millis) -> (i32, u32, u32, u8, i64) {
    let ist = t + crate::IST_OFFSET_MS;
    let days = ist.div_euclid(DAY_MS);
    let tod = ist.rem_euclid(DAY_MS);
    let (y, m, d) = civil_from_days(days);
    // 1970-01-01 was a Thursday, so day 0 is weekday 3.
    let weekday = (days + 3).rem_euclid(7) as u8;
    (y, m, d, weekday, tod)
}

/// The instant of an IST wall time.
pub fn from_ist(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> Millis {
    days_from_civil(year, month, day) * DAY_MS
        + (hour as i64) * HOUR_MS
        + (minute as i64) * MINUTE_MS
        - crate::IST_OFFSET_MS
}
