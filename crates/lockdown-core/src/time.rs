//! Trusted time (R23 to R27). The core never reads a clock. The service passes samples in.

use crate::model::Millis;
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

/// Combine samples (R23). Needs at least 2 NTP and at least 2 HTTPS sources that agree.
/// Drops samples more than 2 s from the median (after moving each to the same `mono`).
/// Returns `None` when fewer than 3 samples remain or the two kinds disagree by more than 2 s.
pub fn combine(samples: &[Sample], at_mono: Millis, boot_id: &str) -> Option<Anchor> {
    let _ = (samples, at_mono, boot_id);
    todo!("T10")
}

/// Trusted now (R24, R25): anchor time plus monotonic elapsed. `None` when there is no anchor for this
/// boot. The result is never below `floor` (the last trusted time saved, R27).
pub fn now(anchor: Option<&Anchor>, mono: Millis, boot_id: &str, floor: Option<Millis>) -> Option<Millis> {
    let _ = (anchor, mono, boot_id, floor);
    todo!("T10")
}

/// Format an instant as IST for display (R13). `use_24h` picks `18:05` or `6:05 PM`.
pub fn format_ist(t: Millis, use_24h: bool) -> String {
    let _ = (t, use_24h);
    todo!("T10")
}

/// IST calendar parts of an instant: (year, month 1-12, day 1-31, weekday 0=Mon, ms since IST midnight).
pub fn ist_parts(t: Millis) -> (i32, u32, u32, u8, i64) {
    let _ = t;
    todo!("T10")
}

/// The instant of an IST wall time.
pub fn from_ist(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> Millis {
    let _ = (year, month, day, hour, minute);
    todo!("T10")
}

/// Parse one NTP server reply (48 bytes) into UTC ms, given the client's send and receive monotonic times
/// and the client's send time as written into the request. Returns `None` for a bad or unsynced reply.
pub fn parse_ntp_reply(reply: &[u8], t_send_mono: Millis, t_recv_mono: Millis) -> Option<(Millis, Millis)> {
    let _ = (reply, t_send_mono, t_recv_mono);
    todo!("T10")
}

/// Parse an HTTP `Date` header (RFC 7231 IMF-fixdate) into UTC ms.
pub fn parse_http_date(value: &str) -> Option<Millis> {
    let _ = value;
    todo!("T10")
}
