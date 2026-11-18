//! IST calendar (R13, R16, R25, R46). Fixed +05:30; never reads the PC time zone.

use crate::model::Millis;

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
