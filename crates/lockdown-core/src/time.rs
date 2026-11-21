//! Trusted time (R23 to R27). The core never reads a clock. The service passes samples in.

use crate::model::{EndRule, Millis, Schedule};
use crate::schedule;
use serde::{Deserialize, Serialize};

/// One answer from a time source, taken at monotonic time `mono`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    pub source: String,
    /// `ntp` or `https`.
    pub kind: SourceKind,
    pub utc: Millis,
    pub mono: Millis,
    /// Round trip in ms. HTTPS Date has 1 s resolution, so its error is at least 1000.
    pub rtt: Millis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Ntp,
    Https,
}

/// The trusted anchor: at monotonic `mono` (same boot) the trusted time was `utc`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub utc: Millis,
    pub mono: Millis,
    pub boot_id: String,
}

/// Seconds between the NTP epoch (1900) and the Unix epoch (1970).
const NTP_UNIX_OFFSET_S: i64 = 2_208_988_800;

const OUTLIER_MS: Millis = 2000;
const MIN_SURVIVORS: usize = 3;

/// Days in the proleptic Gregorian calendar before 1970-01-01 are subtracted inside.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = ((m as i64) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Combine samples (R23). The service asks at least 2 NTP and 2 HTTPS sources.
/// Move each sample to `at_mono` (utc + at_mono - mono), take the median, drop samples more than 2 s
/// from it. Returns `None` unless at least 3 samples remain and both kinds remain. The anchor is the
/// median of the survivors, preferring NTP precision: the median of surviving NTP samples.
pub fn combine(samples: &[Sample], at_mono: Millis, boot_id: &str) -> Option<Anchor> {
    if samples.is_empty() {
        return None;
    }
    let shifted: Vec<Millis> = samples.iter().map(|s| s.utc + (at_mono - s.mono)).collect();
    let med = median(&shifted);
    let survivors: Vec<(Millis, SourceKind)> = shifted
        .iter()
        .zip(samples)
        .filter(|(utc, _)| (*utc - med).abs() <= OUTLIER_MS)
        .map(|(utc, s)| (*utc, s.kind))
        .collect();
    if survivors.len() < MIN_SURVIVORS {
        return None;
    }
    let has_ntp = survivors.iter().any(|(_, k)| *k == SourceKind::Ntp);
    let has_https = survivors.iter().any(|(_, k)| *k == SourceKind::Https);
    if !(has_ntp && has_https) {
        return None;
    }
    let ntp: Vec<Millis> = survivors
        .iter()
        .filter(|(_, k)| *k == SourceKind::Ntp)
        .map(|(utc, _)| *utc)
        .collect();
    Some(Anchor {
        utc: median(&ntp),
        mono: at_mono,
        boot_id: boot_id.to_string(),
    })
}

/// Median of a slice of ms values. Even counts average the two middle values.
fn median(values: &[Millis]) -> Millis {
    debug_assert!(!values.is_empty());
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2
    }
}

/// Trusted now (R24, R25): anchor time plus monotonic elapsed. `None` when there is no anchor for this
/// boot. The result is never below `floor` (the last trusted time saved, R27).
pub fn now(
    anchor: Option<&Anchor>,
    mono: Millis,
    boot_id: &str,
    floor: Option<Millis>,
) -> Option<Millis> {
    let a = anchor?;
    if a.boot_id != boot_id {
        return None;
    }
    let mut t = a.utc + (mono - a.mono);
    if let Some(f) = floor {
        if t < f {
            t = f;
        }
    }
    Some(t)
}

/// The offline lower bound (R26, R27 addendum of 21 Nov 2026): `saved` (the sealed
/// `last_trusted`, itself never later than the real time) plus the awake time counted since it
/// was set, read at `awake_saved` and `awake_now` on the same awake clock of this process. The
/// awake clock never counts sleep and a user cannot set it, so the sum is never later than the
/// real time. 0.1 % (rounded up) comes off the count for clock-rate error. `None` when nothing
/// is saved or the readings are bad (negative, or the clock went back): then nothing ends early.
pub fn lower_bound(
    saved: Option<Millis>,
    awake_saved: Millis,
    awake_now: Millis,
) -> Option<Millis> {
    let saved = saved?;
    if awake_saved < 0 || awake_now < awake_saved {
        return None;
    }
    let delta = awake_now - awake_saved;
    saved.checked_add(delta - delta / 1000 - i64::from(delta % 1000 != 0))
}

/// True when `bound`, a lower bound of the real time, proves that a timed block is over: its
/// last occurrence ended at or before `bound`. Only `At` ends count; an until-restart block
/// (R8) keeps its boot rule. With no bound nothing is proved (R26, R27).
pub fn ended_by(s: &Schedule, bound: Option<Millis>, boot_id: &str) -> bool {
    matches!(s.end, EndRule::At { .. }) && bound.is_some_and(|b| schedule::has_ended(s, b, boot_id))
}

/// Read one 32.32 fixed point NTP timestamp as UTC ms.
fn read_ntp_ts(ts: &[u8]) -> Option<Millis> {
    let raw = u64::from_be_bytes(ts.try_into().ok()?);
    let secs = (raw >> 32) as u32;
    let frac = raw as u32;
    if secs == 0 && frac == 0 {
        return None;
    }
    let ms = (u64::from(frac) * 1000 + (1 << 31)) >> 32;
    // NTP era 0 ends on 7 Feb 2036. Seconds below 2^31 are read as era 1 (after 2036).
    let secs = if secs < 0x8000_0000 {
        i64::from(secs) + (1i64 << 32)
    } else {
        i64::from(secs)
    };
    Some((secs - NTP_UNIX_OFFSET_S) * 1000 + ms as i64)
}

/// Parse one NTP server reply (48 bytes) into UTC ms, given the client's send and receive monotonic times
/// and the client's send time as written into the request. Returns `None` for a bad or unsynced reply.
/// Returns (UTC ms at `t_recv_mono`, round trip ms). utc = t3 + (rtt - (t3 - t2)) / 2. Rejects mode != 4,
/// stratum 0 or >= 16, leap indicator 3, a zero transmit time, or a reply shorter than 48 bytes.
pub fn parse_ntp_reply(
    reply: &[u8],
    t_send_mono: Millis,
    t_recv_mono: Millis,
) -> Option<(Millis, Millis)> {
    if reply.len() < 48 {
        return None;
    }
    let first = reply[0];
    let leap = first >> 6;
    let mode = first & 0x07;
    let stratum = reply[1];
    if mode != 4 || leap == 3 || stratum == 0 || stratum >= 16 {
        return None;
    }
    let t2_ms = read_ntp_ts(&reply[32..40])?;
    let t3_ms = read_ntp_ts(&reply[40..48])?;
    let rtt = t_recv_mono - t_send_mono;
    let processing = t3_ms - t2_ms;
    let utc = t3_ms + (rtt - processing) / 2;
    Some((utc, rtt))
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Parse an HTTP `Date` header (RFC 7231 IMF-fixdate) into UTC ms.
pub fn parse_http_date(value: &str) -> Option<Millis> {
    let b = value.as_bytes();
    // "ddd, dd mmm yyyy hh:mm:ss GMT" is 29 bytes. Non-ASCII input would make the slices below panic.
    if b.len() != 29 || !value.is_ascii() {
        return None;
    }
    // Shape: "ddd, dd mmm yyyy hh:mm:ss GMT".
    if b[3] != b','
        || b[4] != b' '
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || b[25] != b' '
    {
        return None;
    }
    if b[19] != b':' || b[22] != b':' || &value[26..29] != "GMT" {
        return None;
    }
    let day = read_u32(b, 5, 2)?;
    let month = MONTHS.iter().position(|m| &value[8..11] == *m)? as u32 + 1;
    let year = read_u32(b, 12, 4)?;
    let hour = read_u32(b, 17, 2)?;
    let min = read_u32(b, 20, 2)?;
    let sec = read_u32(b, 23, 2)?;
    if !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days_in_month: u32 = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            let y = i64::from(year);
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
    };
    if day > days_in_month {
        return None;
    }
    let days = days_from_civil(i64::from(year), month, day);
    // The weekday name must match the date (1 Jan 1970 was a Thursday; Sunday = 0).
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let name = &value[0..3];
    let weekday = WEEKDAYS.iter().position(|w| *w == name);
    if weekday != Some(((days + 4) % 7) as usize) {
        return None;
    }
    Some(
        days * 86_400_000
            + i64::from(hour) * 3_600_000
            + i64::from(min) * 60_000
            + i64::from(sec) * 1000,
    )
}

/// Read exactly `len` ASCII digits at `pos` as u32.
fn read_u32(b: &[u8], pos: usize, len: usize) -> Option<u32> {
    let mut v: u32 = 0;
    for &c in &b[pos..pos + len] {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(c - b'0');
    }
    Some(v)
}
