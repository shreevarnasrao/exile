//! The lock (R18 to R22, R28, R31, R32). Every change to `State` goes through `apply`.

use crate::model::{AppEntry, AppList, Millis, Schedule, Settings, State};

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
    AddSchedule {
        schedule: Schedule,
    },
    RemoveSchedule {
        id: String,
    },
    /// R21: a schedule that starts at `now`.
    StartNow {
        list_id: String,
        minutes: u32,
        id: String,
    },
    StartTest {
        list_id: String,
        minutes: u32,
        id: String,
    },
    CancelTest {
        id: String,
    },
    UpdateSettings {
        settings: Settings,
    },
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
}

/// True when any schedule (not test mode) has not ended. Unknown time (`None`) counts as locked
/// if any non-test schedule exists that has not provably ended.
pub fn is_locked(state: &State, now: Option<Millis>, boot_id: &str) -> bool {
    let _ = (state, now, boot_id);
    todo!("T09")
}

/// Apply one change. On error the state is unchanged. On success `generation` grows by one.
/// `Quit` and `Uninstall` change nothing; they return Ok only when not locked.
pub fn apply(
    state: &mut State,
    change: Change,
    now: Option<Millis>,
    boot_id: &str,
) -> Result<(), LockError> {
    let _ = (state, change, now, boot_id);
    todo!("T09")
}

/// True when `new` is the same as or stricter than `old` (R20, R22).
pub fn settings_not_looser(old: &Settings, new: &Settings) -> bool {
    let _ = (old, new);
    todo!("T09")
}
