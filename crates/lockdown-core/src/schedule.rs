//! Schedule validation, occurrences, breaks (R7 to R9, R16, R21, R31, R46).

use crate::model::{AllowanceUse, EndRule, Millis, Repeat, Schedule};

const MIN_MS: Millis = 60_000;
const DAY_MS: Millis = 86_400_000;
const TEST_MIN_MS: Millis = 5 * MIN_MS;
const TEST_MAX_MS: Millis = 10 * MIN_MS;
/// R18 addendum, R21: one block lasts at most one year (525600 minutes).
const MAX_BLOCK_MS: Millis = 525_600 * MIN_MS;
/// R53: the intention holds at most 80 characters.
const MAX_INTENTION_CHARS: usize = 80;
/// The allowance is at most 1/ALLOWANCE_RATIO of the block: 3 minutes locked to 1 free.
pub const ALLOWANCE_RATIO: Millis = 4;

/// The largest allowance, in minutes, for a block of `block_min` minutes (and never over a day).
pub fn max_allowance_min(block_min: u64) -> u32 {
    (block_min / ALLOWANCE_RATIO as u64).min(1440) as u32
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ScheduleError {
    #[error("the end is not after the start")]
    EndBeforeStart,
    #[error("a repeat needs a last date")]
    RepeatNeedsEnd,
    #[error("one occurrence of a repeat lasts at most 24 hours")]
    OccurrenceTooLong,
    #[error("work and break minutes must be 1 to 1440 (one day)")]
    BadBreaks,
    #[error("test mode lasts 5 to 10 minutes")]
    BadTestLength,
    #[error("the list does not exist")]
    NoSuchList,
    #[error("a repeat needs at least one weekday")]
    NoWeekdays,
    #[error("an allowance is at most 1 hour for every 4 hours of the block (3 locked to 1 free)")]
    BadAllowance,
    #[error("use breaks or an allowance, not both")]
    BreaksAndAllowance,
    #[error("test mode has no allowance")]
    TestAllowance,
    #[error("weekdays are 0 (Monday) to 6 (Sunday)")]
    BadWeekday,
    #[error("a block lasts at most one year")]
    TooLong,
    #[error("the intention is at most 80 characters")]
    IntentionTooLong,
    #[error("a new block needs a fixed end; until restart is gone (a restart would end it)")]
    UntilRestartGone,
}

/// Floor division and the least non-negative remainder. Every caller passes a positive `b`
/// (`DAY_MS` or `7`), where these are the plain floor forms. RT7L-01: `a` carries instants
/// that came over the pipe, so the Euclidean forms are used; the hand-rolled
/// `a - floordiv(a, b) * b` could overflow its own multiply near `i64::MIN`, and only the
/// IST offset shift keeps `ist_tod`'s argument away from that window.
fn floordiv(a: Millis, b: Millis) -> Millis {
    a.div_euclid(b)
}

fn floormod(a: Millis, b: Millis) -> Millis {
    a.rem_euclid(b)
}

/// IST day number (days since the epoch, in IST days) of an instant. RT7L-01: `t` can be a
/// hostile stored instant, so the offset add saturates instead of overflowing.
fn ist_day(t: Millis) -> Millis {
    floordiv(t.saturating_add(crate::IST_OFFSET_MS), DAY_MS)
}

/// Milliseconds since IST midnight of the IST day of `t` (saturating at the extremes).
fn ist_tod(t: Millis) -> Millis {
    floormod(t.saturating_add(crate::IST_OFFSET_MS), DAY_MS)
}

/// Weekday (0 = Monday) of an IST day number.
fn ist_weekday(day: Millis) -> u8 {
    floormod(day + 3, 7) as u8
}

/// The instant of an IST day number at `tod` ms past IST midnight (saturating at the
/// extremes; a hostile day number can never overflow).
fn day_instant(day: Millis, tod: Millis) -> Millis {
    day.saturating_mul(DAY_MS)
        .saturating_add(tod)
        .saturating_sub(crate::IST_OFFSET_MS)
}

/// The longest break cycle a schedule may hold: at most one day on each side (R9).
const MAX_BREAK_MIN: u32 = 1440;

/// True when the break fields cannot hold a break cycle at all (RT7L-01): a minute of 0,
/// or one over the one-day cap, would overflow the u32 cycle sum or divide by zero.
/// Such a schedule is never in a break: it enforces straight through.
fn break_bound_ok(b: &crate::model::Breaks) -> bool {
    b.work_min > 0 && b.break_min > 0 && b.work_min <= MAX_BREAK_MIN && b.break_min <= MAX_BREAK_MIN
}

fn repeat_until(rep: &Repeat) -> Millis {
    match rep {
        Repeat::Daily { until } => *until,
        Repeat::Weekdays { until, .. } => *until,
    }
}

/// Length of one occurrence, `None` for an open-ended UntilRestart rule.
fn occurrence_len(s: &Schedule) -> Option<Millis> {
    match &s.end {
        EndRule::At { end } => Some(end.saturating_sub(s.start)),
        EndRule::UntilRestart { .. } => None,
    }
}

/// Occurrence starts of a repeating schedule that are strictly after `low`, strictly before
/// `upper`, and start before the repeat's until. `low` may be `None` for no lower bound.
/// Callers bound `upper` to a near instant, so this walks a bounded range of days.
fn repeat_starts(s: &Schedule, rep: &Repeat, low: Option<Millis>, upper: Millis) -> Vec<Millis> {
    let stop = upper.min(repeat_until(rep));
    if s.start >= stop {
        return Vec::new();
    }
    match rep {
        Repeat::Daily { .. } => {
            // RT7L-01: the start and stop instants come over the pipe, so each difference
            // saturates instead of overflowing (the checked ops in the walk skip the rest).
            let first_k = match low {
                Some(l) if l >= s.start => l.saturating_sub(s.start) / DAY_MS + 1,
                _ => 0,
            };
            let last_k = (stop - 1).saturating_sub(s.start) / DAY_MS;
            (first_k.max(0)..=last_k)
                .filter_map(|k| s.start.checked_add(k.checked_mul(DAY_MS)?))
                .collect()
        }
        Repeat::Weekdays { days, .. } => {
            if days.is_empty() {
                return Vec::new();
            }
            let start_day = ist_day(s.start);
            let tod = ist_tod(s.start);
            let first_day = start_day.max(match low {
                Some(l) => {
                    floordiv(
                        l.saturating_add(crate::IST_OFFSET_MS).saturating_sub(tod),
                        DAY_MS,
                    ) + 1
                }
                None => start_day,
            });
            let last_day = floordiv(
                (stop - 1)
                    .saturating_add(crate::IST_OFFSET_MS)
                    .saturating_sub(tod),
                DAY_MS,
            );
            let mut out = Vec::new();
            let mut d = first_day;
            while d <= last_day {
                if days.contains(&ist_weekday(d)) {
                    out.push(day_instant(d, tod));
                }
                d += 1;
            }
            out
        }
    }
}

/// The last occurrence start of a repeat that is before its until, if any. O(1).
fn last_repeat_start(s: &Schedule, rep: &Repeat) -> Option<Millis> {
    let until = repeat_until(rep);
    if s.start >= until {
        return None;
    }
    match rep {
        Repeat::Daily { .. } => {
            let k = (until - 1).saturating_sub(s.start) / DAY_MS;
            s.start.checked_add(k.checked_mul(DAY_MS)?)
        }
        Repeat::Weekdays { days, .. } => {
            if days.is_empty() {
                return None;
            }
            let start_day = ist_day(s.start);
            let tod = ist_tod(s.start);
            // The last candidate day whose occurrence can start before until.
            let mut d = floordiv(
                (until - 1)
                    .saturating_add(crate::IST_OFFSET_MS)
                    .saturating_sub(tod),
                DAY_MS,
            );
            let mut steps = 0;
            while steps < 8 {
                if d < start_day {
                    return None;
                }
                if days.contains(&ist_weekday(d)) {
                    let st = day_instant(d, tod);
                    if st < until {
                        return Some(st);
                    }
                }
                d -= 1;
                steps += 1;
            }
            None
        }
    }
}

/// The start of the At-rule occurrence that contains `now`, if any. Breaks and cancellation are
/// not considered here.
fn at_occurrence(s: &Schedule, now: Millis) -> Option<Millis> {
    let EndRule::At { end } = &s.end else {
        return None;
    };
    if now < s.start {
        return None;
    }
    match &s.repeat {
        None => (now < *end).then_some(s.start),
        Some(rep) => {
            // RT7L-01: end and start come over the pipe; the length saturates and the low
            // bound of the walk cannot underflow.
            let len = end.saturating_sub(s.start);
            if len <= 0 {
                return None;
            }
            repeat_starts(s, rep, Some(now.saturating_sub(len)), now.saturating_add(1))
                .into_iter()
                .last()
        }
    }
}

/// True when minute `m` since `occ_start` falls in a break cycle (R9). RT7L-01: the fields
/// come over the pipe, so the cycle is added in Millis and a schedule stored with break
/// numbers outside the `validate` bounds is treated as never in a break (it enforces).
fn break_at(s: &Schedule, occ_start: Millis, now: Millis) -> bool {
    let Some(b) = s.breaks else {
        return false;
    };
    if !break_bound_ok(&b) || now < occ_start {
        return false;
    }
    let cycle_min = b.work_min as Millis + b.break_min as Millis;
    let m = now.saturating_sub(occ_start) / MIN_MS;
    m % cycle_min >= b.work_min as Millis
}

/// Check a new schedule before save.
pub fn validate(s: &Schedule, list_exists: bool) -> Result<(), ScheduleError> {
    if !list_exists {
        return Err(ScheduleError::NoSuchList);
    }
    // Owner, 23 Nov 2026: a restart ended an Until-restart block, so it was too easy to
    // bypass. No new one is saved; one already stored still holds until its restart (R20).
    if matches!(s.end, EndRule::UntilRestart { .. }) {
        return Err(ScheduleError::UntilRestartGone);
    }
    let len = occurrence_len(s);
    if len.is_some_and(|l| l <= 0) {
        return Err(ScheduleError::EndBeforeStart);
    }
    if s.repeat.is_none() && len.is_some_and(|l| l > MAX_BLOCK_MS) {
        return Err(ScheduleError::TooLong);
    }
    if let Some(i) = &s.intention {
        if i.chars().count() > MAX_INTENTION_CHARS {
            return Err(ScheduleError::IntentionTooLong);
        }
    }
    if s.test_mode {
        let fits =
            len.is_some_and(|l| (TEST_MIN_MS..=TEST_MAX_MS).contains(&l)) && s.repeat.is_none();
        if !fits {
            return Err(ScheduleError::BadTestLength);
        }
    }
    if let Some(b) = &s.breaks {
        if !break_bound_ok(b) {
            return Err(ScheduleError::BadBreaks);
        }
    }
    if let Some(a) = s.allowance_min {
        if s.test_mode {
            return Err(ScheduleError::TestAllowance);
        }
        if s.breaks.is_some() {
            return Err(ScheduleError::BreaksAndAllowance);
        }
        // Owner, 23 Nov 2026: at most one free minute for every three locked ones, so a
        // 4-hour block allows at most 1 hour.
        let fits = len.is_some_and(|l| (a as Millis).saturating_mul(ALLOWANCE_RATIO * MIN_MS) <= l);
        if !allowance_bound_ok(a) || !fits {
            return Err(ScheduleError::BadAllowance);
        }
    }
    if let Some(rep) = &s.repeat {
        if matches!(s.end, EndRule::UntilRestart { .. }) {
            return Err(ScheduleError::RepeatNeedsEnd);
        }
        if repeat_until(rep) <= s.start {
            return Err(ScheduleError::RepeatNeedsEnd);
        }
        if let Repeat::Weekdays { days, .. } = rep {
            if days.is_empty() {
                return Err(ScheduleError::NoWeekdays);
            }
            if days.iter().any(|d| *d > 6) {
                return Err(ScheduleError::BadWeekday);
            }
        }
        if len.is_some_and(|l| l > DAY_MS) {
            return Err(ScheduleError::OccurrenceTooLong);
        }
    }
    Ok(())
}

/// True when the schedule has an occurrence that contains `now` and that occurrence is not in a break.
/// `boot_id` is the current boot. A cancelled schedule is never enforcing.
pub fn is_enforcing(s: &Schedule, now: Millis, boot_id: &str) -> bool {
    if s.cancelled {
        return false;
    }
    match &s.end {
        EndRule::UntilRestart { boot_id: saved } => {
            now >= s.start && boot_id == saved && !break_at(s, s.start, now)
        }
        EndRule::At { .. } => at_occurrence(s, now).is_some_and(|st| !break_at(s, st, now)),
    }
}

/// True when the schedule is in an occurrence (break or not).
pub fn is_in_occurrence(s: &Schedule, now: Millis, boot_id: &str) -> bool {
    match &s.end {
        EndRule::UntilRestart { boot_id: saved } => now >= s.start && boot_id == saved,
        EndRule::At { .. } => at_occurrence(s, now).is_some(),
    }
}

/// True when the schedule can never enforce again after `now` (its last occurrence ended, it was
/// cancelled, or its restart happened). Only an ended schedule may be removed (R18).
pub fn has_ended(s: &Schedule, now: Millis, boot_id: &str) -> bool {
    if s.cancelled {
        return true;
    }
    match &s.end {
        EndRule::UntilRestart { boot_id: saved } => now >= s.start && boot_id != saved,
        EndRule::At { end } => match &s.repeat {
            None => now >= *end,
            Some(rep) => match last_repeat_start(s, rep) {
                None => true,
                Some(st) => occurrence_len(s)
                    .is_none_or(|len| st.checked_add(len).is_none_or(|last_end| now >= last_end)),
            },
        },
    }
}

/// True when the service may drop this schedule from the saved state: it had already ended a
/// full day before `now` (a cancelled one: its start is over a day old). An ended schedule can
/// never enforce again (R18), so dropping it changes no block; it keeps the state small.
pub fn prunable(s: &Schedule, now: Millis, boot_id: &str) -> bool {
    let Some(past) = now.checked_sub(DAY_MS) else {
        return false;
    };
    if s.cancelled {
        return past >= s.start;
    }
    has_ended(s, past, boot_id)
}

/// The allowance bounds: 1 minute to one day.
pub fn allowance_bound_ok(min: u32) -> bool {
    (1..=1440).contains(&min)
}

/// The allowance budget of one occurrence in ms.
pub fn allowance_budget_ms(min: u32) -> u64 {
    u64::from(min) * MIN_MS as u64
}

/// Allowance used by `u` at `now`, the running piece included (never negative).
pub fn allowance_used_at(u: &AllowanceUse, now: Millis) -> u64 {
    let running = u
        .running_since
        .map(|rs| now.saturating_sub(rs).max(0) as u64)
        .unwrap_or(0);
    u.used_ms.saturating_add(running)
}

/// Start of the occurrence that contains `now`: an `At` occurrence, or an `UntilRestart`
/// block of the current boot. Breaks do not matter here; a cancelled schedule has none.
pub fn current_occurrence_start(s: &Schedule, now: Millis, boot_id: &str) -> Option<Millis> {
    if s.cancelled {
        return None;
    }
    match &s.end {
        EndRule::UntilRestart { boot_id: saved } => {
            (now >= s.start && boot_id == saved).then_some(s.start)
        }
        EndRule::At { .. } => at_occurrence(s, now),
    }
}

/// The allowance row of the occurrence that contains `now`, if one exists.
pub fn current_allowance<'a>(
    s: &Schedule,
    uses: &'a [AllowanceUse],
    now: Millis,
    boot_id: &str,
) -> Option<&'a AllowanceUse> {
    let occ = current_occurrence_start(s, now, boot_id)?;
    uses.iter()
        .find(|u| u.schedule_id == s.id && u.occurrence_start == occ)
}

/// True while an allowance piece of the current occurrence runs with budget left: the
/// schedule then does not enforce. A piece that started "after" now, a bad stored budget or
/// a used-up budget counts as not running (the schedule enforces: fail closed).
pub fn allowance_running(s: &Schedule, uses: &[AllowanceUse], now: Millis, boot_id: &str) -> bool {
    let Some(min) = s.allowance_min else {
        return false;
    };
    if !allowance_bound_ok(min) || s.test_mode || s.breaks.is_some() {
        return false;
    }
    current_allowance(s, uses, now, boot_id).is_some_and(|u| {
        u.running_since.is_some_and(|rs| rs <= now)
            && allowance_used_at(u, now) < allowance_budget_ms(min)
    })
}

/// True when `now` is inside a break of the current occurrence (R9).
pub fn in_break(s: &Schedule, now: Millis) -> bool {
    let occ_start = match &s.end {
        // The UntilRestart occurrence runs from its start while its boot id is current.
        EndRule::UntilRestart { .. } => (now >= s.start).then_some(s.start),
        EndRule::At { .. } => at_occurrence(s, now),
    };
    occ_start.is_some_and(|st| break_at(s, st, now))
}

/// Start and end of each occurrence that overlaps [from, to). For display and tests.
pub fn occurrences(s: &Schedule, from: Millis, to: Millis) -> Vec<(Millis, Millis)> {
    if to <= from {
        return Vec::new();
    }
    match &s.end {
        EndRule::UntilRestart { .. } => {
            // One open occurrence from start; for display it is capped at `to`.
            if s.start < to {
                vec![(s.start, to.max(s.start))]
            } else {
                Vec::new()
            }
        }
        EndRule::At { end } => {
            // RT7L-01: the length saturates so hostile instants cannot overflow, and the
            // low bound of the walk cannot go below `from` by more than one occurrence.
            let len = end.saturating_sub(s.start);
            match &s.repeat {
                None => {
                    if s.start < to && *end > from {
                        vec![(s.start, *end)]
                    } else {
                        Vec::new()
                    }
                }
                Some(rep) => {
                    if len <= 0 {
                        return Vec::new();
                    }
                    // The low bound saturates: one repeat span earlier than `to`.
                    repeat_starts(s, rep, Some(from.saturating_sub(len)), to)
                        .into_iter()
                        .filter_map(|st| st.checked_add(len).map(|en| (st, en)))
                        .collect()
                }
            }
        }
    }
}
