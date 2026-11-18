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

/// Combine samples (R23). The service asks at least 2 NTP and 2 HTTPS sources.
/// Move each sample to `at_mono` (utc + at_mono - mono), take the median, drop samples more than 2 s
/// from it. Returns `None` unless at least 3 samples remain and both kinds remain. The anchor is the
/// median of the survivors, preferring NTP precision: the median of surviving NTP samples.
pub fn combine(samples: &[Sample], at_mono: Millis, boot_id: &str) -> Option<Anchor> {
    let _ = (samples, at_mono, boot_id);
    todo!("T10")
}

/// Trusted now (R24, R25): anchor time plus monotonic elapsed. `None` when there is no anchor for this
/// boot. The result is never below `floor` (the last trusted time saved, R27).
pub fn now(
    anchor: Option<&Anchor>,
    mono: Millis,
    boot_id: &str,
    floor: Option<Millis>,
) -> Option<Millis> {
    let _ = (anchor, mono, boot_id, floor);
    todo!("T10")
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
    let _ = (reply, t_send_mono, t_recv_mono);
    todo!("T10")
}

/// Parse an HTTP `Date` header (RFC 7231 IMF-fixdate) into UTC ms.
pub fn parse_http_date(value: &str) -> Option<Millis> {
    let _ = value;
    todo!("T10")
}
