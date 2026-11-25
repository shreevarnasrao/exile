//! The lock (R18 to R22, R28, R31, R32). Every change to `State` goes through `apply`.

use crate::model::{
    AllowanceUse, AppEntry, AppList, BlockAction, EndRule, ListKind, Millis, Schedule, Settings,
    State,
};
use crate::schedule;

const MIN_MS: Millis = 60_000;
/// `StartNow` runs one minute to one year (R21).
const START_NOW_MAX_MIN: u32 = 525_600;
/// The longest schedule id the service stores; the window's ids are far shorter.
const MAX_ID_LEN: usize = 64;
/// Test mode lasts 5 to 10 minutes (R31).
const TEST_MIN_MINUTES: u32 = 5;
const TEST_MAX_MINUTES: u32 = 10;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "op")]
pub enum Change {
    CreateList {
        list: AppList,
    },
    /// Replace a list. While the list is used by a schedule that has not ended, only stricter edits pass.
    UpdateList {
        list: AppList,
    },
    DeleteList {
        id: String,
    },
    /// Add a schedule. Allowed any time, locked or not: a new schedule only adds a block (R20).
    AddSchedule {
        schedule: Schedule,
    },
    /// Works only when the schedule has already ended (R18).
    RemoveSchedule {
        id: String,
    },
    /// R18 addendum (21 Nov 2026): make a one-time block stricter. `start_now` moves the
    /// start of a block that has not started to `now`; `add_minutes` moves its end later.
    /// Allowed any time, locked or not: either only adds blocking. A repeating block, a test
    /// block and an until-restart block cannot be changed this way.
    TightenSchedule {
        id: String,
        #[serde(default)]
        start_now: bool,
        #[serde(default)]
        add_minutes: u32,
    },
    /// R21: a schedule that starts at `now`.
    StartNow {
        list_id: String,
        minutes: u32,
        id: String,
    },
    /// R31: a cancellable block of 5 to 10 minutes.
    StartTest {
        list_id: String,
        minutes: u32,
        id: String,
    },
    CancelTest {
        id: String,
    },
    /// Start spending the allowance of an enforcing schedule (allowed while locked: the
    /// budget was fixed with the schedule).
    StartAllowance {
        schedule_id: String,
    },
    /// Stop spending the allowance (always allowed: it only makes the block stricter).
    StopAllowance {
        schedule_id: String,
    },
    UpdateSettings {
        settings: Settings,
    },
    /// R28: Chrome may be allowed only while no block is active and none is scheduled.
    AllowChrome {
        entry: AppEntry,
    },
    Quit,
    Uninstall,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LockError {
    #[error("a block is active or scheduled, so this is locked")]
    Locked,
    #[error("a saved schedule cannot be changed until it ends")]
    ScheduleFixed,
    #[error("only a test-mode block can be cancelled")]
    NotTestMode,
    #[error("not found")]
    NotFound,
    #[error("invalid: {0}")]
    Invalid(String),
    #[error("Lockdown cannot be stopped or uninstalled, with or without a block")]
    Permanent,
}

/// Owner rule (25 Nov 2026): Lockdown is never stopped or uninstalled, with or without a
/// block. Only a dev-escape test build (never shipped, R40) keeps the old rule, so CI can
/// remove its test service when nothing is locked.
pub fn quit_or_uninstall(
    state: &State,
    now: Option<Millis>,
    boot_id: &str,
) -> Result<(), LockError> {
    if !cfg!(feature = "dev-escape") {
        return Err(LockError::Permanent);
    }
    if is_locked(state, now, boot_id) {
        return Err(LockError::Locked);
    }
    Ok(())
}

/// The refusal of a second list or a block list (owner, 24 Nov 2026).
const ONE_ALLOW_LIST: &str =
    "Lockdown has one list, and it is an allow list. Edit that list on Lists.";

/// True for the Health check's hidden list, the only list beside the user's one allow list.
fn is_check_list(id: &str) -> bool {
    id.starts_with(crate::model::SELF_CHECK_ID_PREFIX)
}

/// A real block (Start now, a schedule) runs only on the user's allow list: never on the
/// Health check's list, never on a block list left in an old state file.
fn require_the_allow_list(state: &State, list_id: &str) -> Result<(), LockError> {
    match state.lists.iter().find(|l| l.id == list_id) {
        Some(l) if l.kind == ListKind::Allow && !is_check_list(&l.id) => Ok(()),
        Some(_) => Err(LockError::Invalid(
            "a block runs only on your allow list".to_string(),
        )),
        None => Err(LockError::NotFound),
    }
}

/// True when the schedule may still enforce: it has not ended. With trusted time unknown every
/// schedule that is not provably over counts, fail closed (R26, R27); an `UntilRestart` end from
/// an older boot is provably over, an `At` end is not.
fn may_enforce(s: &Schedule, now: Option<Millis>, boot_id: &str) -> bool {
    match now {
        Some(t) => !schedule::has_ended(s, t, boot_id),
        None => {
            !s.cancelled
                && match &s.end {
                    EndRule::UntilRestart { boot_id: saved } => saved == boot_id,
                    EndRule::At { .. } => true,
                }
        }
    }
}

/// True when a schedule that has not ended uses this list — the rule of `DeleteList` and the
/// stricter-edit rule of `UpdateList`. With trusted time unknown every schedule that was
/// not cancelled counts (fail closed). The window reads it too, so its Delete button shows
/// exactly the service's rule.
pub fn list_in_use(state: &State, list_id: &str, now: Option<Millis>, boot_id: &str) -> bool {
    state.schedules.iter().any(|s| {
        s.list_id == list_id
            && match now {
                Some(t) => !schedule::has_ended(s, t, boot_id),
                None => !s.cancelled,
            }
    })
}

/// True when every app in `smaller` is on `larger` as an identical entry. Comparing the whole
/// entry matters: dropping a stored PE name or hash from an allowlist entry at the same path would
/// let another exe at that path pass (lead review, R20).
fn subset_of(smaller: &[AppEntry], larger: &[AppEntry]) -> bool {
    smaller.iter().all(|sought| larger.contains(sought))
}

/// True when `new` is `old` with some entries removed, in the same order: only removals are
/// allowed for `chrome_allowed` through `UpdateSettings` while locked (removing is stricter).
fn chrome_removals_only(old: &[AppEntry], new: &[AppEntry]) -> bool {
    let mut rest = old.iter();
    for want in new {
        if !rest.by_ref().any(|have| have == want) {
            return false;
        }
    }
    true
}

/// `t` plus `minutes` minutes, or None on overflow.
fn end_after(t: Millis, minutes: u32) -> Option<Millis> {
    i64::from(minutes)
        .checked_mul(MIN_MS)
        .and_then(|len| t.checked_add(len))
}

fn trusted_time(now: Option<Millis>) -> Result<Millis, LockError> {
    now.ok_or_else(|| LockError::Invalid("trusted time unknown".to_string()))
}

fn require_unused_schedule_id(state: &State, id: &str) -> Result<(), LockError> {
    if id.is_empty() || id.len() > MAX_ID_LEN {
        return Err(LockError::Invalid(
            "a schedule id is 1 to 64 characters".to_string(),
        ));
    }
    if state.schedules.iter().any(|s| s.id == id) {
        return Err(LockError::Invalid(
            "a schedule with this id already exists".to_string(),
        ));
    }
    Ok(())
}

/// True when the machine is locked: some non-test schedule (R31) has not ended. With trusted time
/// unknown (`now` None) the answer is fail closed (R26, R27): a non-test, non-cancelled schedule
/// counts unless its `UntilRestart` boot id differs from the current boot, which proves it ended.
pub fn is_locked(state: &State, now: Option<Millis>, boot_id: &str) -> bool {
    state
        .schedules
        .iter()
        .any(|s| !s.test_mode && may_enforce(s, now, boot_id))
}

/// True when `TightenSchedule` can change this schedule (R18 addendum): a one-time block with
/// an end time that is not a test. Whether it has ended is judged when the change applies.
pub fn can_tighten(s: &Schedule) -> bool {
    !s.test_mode && s.repeat.is_none() && matches!(s.end, EndRule::At { .. })
}

/// Apply one change. On error the state is unchanged. On success `generation` grows by one.
/// `Quit` and `Uninstall` change nothing; a release build always refuses them (see
/// [`quit_or_uninstall`]).
pub fn apply(
    state: &mut State,
    change: Change,
    now: Option<Millis>,
    boot_id: &str,
) -> Result<(), LockError> {
    match change {
        Change::CreateList { list } => {
            if list.name.trim().is_empty() {
                return Err(LockError::Invalid("the list name is empty".to_string()));
            }
            // Owner, 24 Nov 2026: Lockdown has one list, and it is an allow list. Only the
            // Health check's hidden list (its id starts with "check-") stands beside it.
            if !is_check_list(&list.id) {
                if list.kind != ListKind::Allow {
                    return Err(LockError::Invalid(ONE_ALLOW_LIST.to_string()));
                }
                if state.lists.iter().any(|l| !is_check_list(&l.id)) {
                    return Err(LockError::Invalid(ONE_ALLOW_LIST.to_string()));
                }
            }
            if state.lists.iter().any(|l| l.id == list.id) {
                return Err(LockError::Invalid(
                    "a list with this id already exists".to_string(),
                ));
            }
            state.lists.push(list);
        }
        Change::UpdateList { list } => {
            let Some(pos) = state.lists.iter().position(|l| l.id == list.id) else {
                return Err(LockError::NotFound);
            };
            if !is_check_list(&list.id) && list.kind != ListKind::Allow {
                return Err(LockError::Invalid(ONE_ALLOW_LIST.to_string()));
            }
            if list_in_use(state, &list.id, now, boot_id) {
                let old = &state.lists[pos];
                if old.kind != list.kind {
                    return Err(LockError::Locked);
                }
                let strict_enough = match list.kind {
                    // A smaller allowlist blocks more apps; a larger blocklist blocks more
                    // (stricter only, R20). Name changes pass either way.
                    ListKind::Allow => subset_of(&list.apps, &old.apps),
                    ListKind::Block => subset_of(&old.apps, &list.apps),
                };
                if !strict_enough {
                    return Err(LockError::Locked);
                }
            }
            state.lists[pos] = list;
        }
        Change::DeleteList { id } => {
            let Some(pos) = state.lists.iter().position(|l| l.id == id) else {
                return Err(LockError::NotFound);
            };
            if list_in_use(state, &id, now, boot_id) {
                return Err(LockError::Locked);
            }
            state.lists.remove(pos);
        }
        Change::AddSchedule { schedule: s } => {
            let list_exists = state.lists.iter().any(|l| l.id == s.list_id);
            schedule::validate(&s, list_exists).map_err(|e| LockError::Invalid(e.to_string()))?;
            require_unused_schedule_id(state, &s.id)?;
            if s.test_mode {
                return Err(LockError::Invalid(
                    "a test-mode block must use StartTest".to_string(),
                ));
            }
            require_the_allow_list(state, &s.list_id)?;
            // A real block turns protection on (22 Nov 2026): with protection off it would
            // lock the machine and close nothing.
            state.settings.protection_on = true;
            state.schedules.push(s);
        }
        Change::RemoveSchedule { id } => {
            let Some(pos) = state.schedules.iter().position(|s| s.id == id) else {
                return Err(LockError::NotFound);
            };
            if may_enforce(&state.schedules[pos], now, boot_id) {
                return Err(LockError::ScheduleFixed);
            }
            state.schedules.remove(pos);
        }
        Change::TightenSchedule {
            id,
            start_now,
            add_minutes,
        } => {
            let t = trusted_time(now)?;
            let Some(pos) = state.schedules.iter().position(|s| s.id == id) else {
                return Err(LockError::NotFound);
            };
            let old = &state.schedules[pos];
            // can_tighten() says the same; the separate checks give each case its words.
            if old.test_mode {
                return Err(LockError::Invalid(
                    "a test block cannot be changed; end it or let it run".to_string(),
                ));
            }
            if old.repeat.is_some() {
                return Err(LockError::Invalid(
                    "a repeating block cannot be changed; add another block instead".to_string(),
                ));
            }
            let EndRule::At { end } = old.end else {
                return Err(LockError::Invalid(
                    "a block until restart has no end time to change".to_string(),
                ));
            };
            if schedule::has_ended(old, t, boot_id) {
                return Err(LockError::Invalid(
                    "this block has already ended".to_string(),
                ));
            }
            let move_start = start_now && old.start > t;
            if !move_start && add_minutes == 0 {
                return Err(LockError::Invalid("nothing to change".to_string()));
            }
            let mut s = old.clone();
            if move_start {
                s.start = t;
            }
            if add_minutes > 0 {
                let Some(new_end) = end_after(end, add_minutes) else {
                    return Err(LockError::Invalid("minutes too large".to_string()));
                };
                s.end = EndRule::At { end: new_end };
            }
            let EndRule::At { end: new_end } = s.end else {
                unreachable!("the end stays At");
            };
            if new_end - s.start > i64::from(START_NOW_MAX_MIN) * 60_000 {
                return Err(LockError::Invalid(
                    "a block lasts at most one year".to_string(),
                ));
            }
            let list_exists = state.lists.iter().any(|l| l.id == s.list_id);
            schedule::validate(&s, list_exists).map_err(|e| LockError::Invalid(e.to_string()))?;
            state.schedules[pos] = s;
        }
        Change::StartNow {
            list_id,
            minutes,
            id,
        } => {
            let t = trusted_time(now)?;
            if minutes == 0 || minutes > START_NOW_MAX_MIN {
                return Err(LockError::Invalid(
                    "minutes must be 1 to 525600".to_string(),
                ));
            }
            require_unused_schedule_id(state, &id)?;
            if !state.lists.iter().any(|l| l.id == list_id) {
                return Err(LockError::NotFound);
            }
            require_the_allow_list(state, &list_id)?;
            let Some(end) = end_after(t, minutes) else {
                return Err(LockError::Invalid("minutes too large".to_string()));
            };
            state.settings.protection_on = true;
            state.schedules.push(Schedule {
                id,
                list_id,
                start: t,
                end: EndRule::At { end },
                repeat: None,
                breaks: None,
                test_mode: false,
                cancelled: false,
                allowance_min: None,
                intention: None,
            });
        }
        Change::StartTest {
            list_id,
            minutes,
            id,
        } => {
            let t = trusted_time(now)?;
            if !(TEST_MIN_MINUTES..=TEST_MAX_MINUTES).contains(&minutes) {
                return Err(LockError::Invalid(
                    "test mode lasts 5 to 10 minutes".to_string(),
                ));
            }
            require_unused_schedule_id(state, &id)?;
            if !state.lists.iter().any(|l| l.id == list_id) {
                return Err(LockError::NotFound);
            }
            let Some(end) = end_after(t, minutes) else {
                return Err(LockError::Invalid("minutes too large".to_string()));
            };
            state.schedules.push(Schedule {
                id,
                list_id,
                start: t,
                end: EndRule::At { end },
                repeat: None,
                breaks: None,
                test_mode: true,
                cancelled: false,
                allowance_min: None,
                intention: None,
            });
        }
        Change::CancelTest { id } => {
            let Some(s) = state.schedules.iter_mut().find(|s| s.id == id) else {
                return Err(LockError::NotFound);
            };
            if !s.test_mode {
                return Err(LockError::NotTestMode);
            }
            s.cancelled = true;
        }
        Change::StartAllowance { schedule_id } => {
            // Allowed while locked: the budget was fixed when the schedule was made (R18).
            let Some(t) = now else {
                return Err(LockError::Invalid(
                    "the allowance needs trusted time; try again in a moment".to_string(),
                ));
            };
            let Some(s) = state.schedules.iter().find(|s| s.id == schedule_id) else {
                return Err(LockError::NotFound);
            };
            let Some(min) = s.allowance_min else {
                return Err(LockError::Invalid(
                    "this block has no allowance".to_string(),
                ));
            };
            if !schedule::allowance_bound_ok(min) || s.test_mode || s.breaks.is_some() {
                return Err(LockError::Invalid(
                    "this block has no allowance".to_string(),
                ));
            }
            if !schedule::is_enforcing(s, t, boot_id) {
                return Err(LockError::Invalid(
                    "this block is not running now".to_string(),
                ));
            }
            let Some(occ) = schedule::current_occurrence_start(s, t, boot_id) else {
                return Err(LockError::Invalid(
                    "this block is not running now".to_string(),
                ));
            };
            let budget = schedule::allowance_budget_ms(min);
            let id = s.id.clone();
            match state
                .allowance_use
                .iter_mut()
                .find(|u| u.schedule_id == id && u.occurrence_start == occ)
            {
                Some(u) => {
                    if u.running_since.is_some() {
                        return Err(LockError::Invalid(
                            "the allowance is already running".to_string(),
                        ));
                    }
                    if u.used_ms >= budget {
                        return Err(LockError::Invalid(
                            "the allowance for this block is used up".to_string(),
                        ));
                    }
                    u.running_since = Some(t);
                }
                None => state.allowance_use.push(AllowanceUse {
                    schedule_id: id,
                    occurrence_start: occ,
                    used_ms: 0,
                    running_since: Some(t),
                }),
            }
        }
        Change::StopAllowance { schedule_id } => {
            // Always allowed: it only makes the block stricter. With no trusted time the
            // elapsed time of the piece is unknown, so the whole budget counts as used
            // (fail closed: time is never given back).
            let budget = state
                .schedules
                .iter()
                .find(|s| s.id == schedule_id)
                .and_then(|s| s.allowance_min)
                .map(schedule::allowance_budget_ms)
                .unwrap_or(0);
            for u in state
                .allowance_use
                .iter_mut()
                .filter(|u| u.schedule_id == schedule_id && u.running_since.is_some())
            {
                let used = match now {
                    Some(t) => schedule::allowance_used_at(u, t),
                    None => budget,
                };
                u.used_ms = used.min(budget);
                u.running_since = None;
            }
        }
        Change::UpdateSettings { settings } => {
            if is_locked(state, now, boot_id)
                && (!settings_not_looser(&state.settings, &settings)
                    || !chrome_removals_only(
                        &state.settings.chrome_allowed,
                        &settings.chrome_allowed,
                    ))
            {
                return Err(LockError::Locked);
            }
            state.settings = settings;
        }
        Change::AllowChrome { entry } => {
            // Chrome can be added only while no block is active and none is scheduled, test
            // blocks included (R28, R31).
            if is_locked(state, now, boot_id)
                || state.schedules.iter().any(|s| may_enforce(s, now, boot_id))
            {
                return Err(LockError::Locked);
            }
            if state
                .settings
                .chrome_allowed
                .iter()
                .all(|e| e.path != entry.path)
            {
                state.settings.chrome_allowed.push(entry);
            }
        }
        // Never in a release build (owner, 25 Nov 2026); no state change, no generation bump.
        Change::Quit | Change::Uninstall => return quit_or_uninstall(state, now, boot_id),
    }
    state.generation += 1;
    Ok(())
}

/// True when `new` is the same as or stricter than `old` (R20, R22). The notice switches and the
/// clock format never loosen a block (R13, R14), so they may change freely.
pub fn settings_not_looser(old: &Settings, new: &Settings) -> bool {
    let keeps_on = |was: bool, is: bool| !was || is;
    keeps_on(old.block_task_manager, new.block_task_manager)
        && keeps_on(old.block_settings, new.block_settings)
        && keeps_on(old.protection_on, new.protection_on)
        && (old.action != BlockAction::Close || new.action != BlockAction::Minimize)
        && new
            .chrome_allowed
            .iter()
            .all(|e| old.chrome_allowed.contains(e))
}
