//! Schedule validation, occurrences, breaks (R7 to R9, R16, R21, R31, R46).

use crate::model::{Millis, Schedule};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ScheduleError {
    #[error("the end is not after the start")]
    EndBeforeStart,
    #[error("a repeat needs a last date")]
    RepeatNeedsEnd,
    #[error("one occurrence of a repeat lasts at most 24 hours")]
    OccurrenceTooLong,
    #[error("test mode lasts 5 to 10 minutes")]
    BadTestLength,
    #[error("the list does not exist")]
    NoSuchList,
    #[error("a repeat needs at least one weekday")]
    NoWeekdays,
}

/// Check a new schedule before save.
pub fn validate(s: &Schedule, list_exists: bool) -> Result<(), ScheduleError> {
    let _ = (s, list_exists);
    todo!("T07")
}

/// True when the schedule has an occurrence that contains `now` and that occurrence is not in a break.
/// `boot_id` is the current boot. A cancelled schedule is never enforcing.
pub fn is_enforcing(s: &Schedule, now: Millis, boot_id: &str) -> bool {
    let _ = (s, now, boot_id);
    todo!("T07")
}

/// True when the schedule is in an occurrence (break or not).
pub fn is_in_occurrence(s: &Schedule, now: Millis, boot_id: &str) -> bool {
    let _ = (s, now, boot_id);
    todo!("T07")
}

/// True when the schedule can never enforce again after `now` (its last occurrence ended, it was
/// cancelled, or its restart happened). Only an ended schedule may be removed (R18).
pub fn has_ended(s: &Schedule, now: Millis, boot_id: &str) -> bool {
    let _ = (s, now, boot_id);
    todo!("T07")
}

/// True when `now` is inside a break of the current occurrence (R9).
pub fn in_break(s: &Schedule, now: Millis) -> bool {
    let _ = (s, now);
    todo!("T07")
}

/// Start and end of each occurrence that overlaps [from, to). For display and tests.
pub fn occurrences(s: &Schedule, from: Millis, to: Millis) -> Vec<(Millis, Millis)> {
    let _ = (s, from, to);
    todo!("T07")
}
