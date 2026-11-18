//! Lockdown core: lists, schedules, the stricter-union rule, the lock, trusted time and signed state.
//!
//! No OS calls live here. The service gives the core plain data (`ProcessInfo`, time samples,
//! the boot id) and acts on what the core returns. Every instant is Unix milliseconds in UTC.
//! IST (+05:30, no DST) is used only to show times and to find repeat days.

pub mod chrome;
pub mod enforce;
pub mod exempt;
pub mod ipc;
pub mod ist;
pub mod lists;
pub mod lock;
pub mod matching;
pub mod model;
pub mod policy;
pub mod schedule;
pub mod state;
pub mod time;

pub use model::*;

/// IST offset from UTC in milliseconds. Asia/Kolkata has had no DST since 1945.
pub const IST_OFFSET_MS: i64 = 19_800_000;
