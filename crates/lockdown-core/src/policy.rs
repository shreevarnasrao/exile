//! The stricter-union decision (R1, R2, R17, R28, R10, R11, R45).

use crate::chrome::{chrome_is_allowed, is_chrome};
use crate::exempt::{is_settings_app, is_system_exempt, is_task_manager};
use crate::matching::{allow_entry_matches, block_entry_matches};
use crate::model::{AppList, EndRule, ListKind, Millis, Os, ProcessInfo, State};
use crate::schedule::{allowance_running, is_enforcing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block,
}

pub struct PolicyInput<'a> {
    pub state: &'a State,
    /// `None` when trusted time is unknown. Then every schedule that has not provably ended counts as
    /// enforcing (fail closed, R26, R27), except test-mode blocks past their 10-minute cap on the monotonic clock.
    pub now: Option<Millis>,
    pub boot_id: &'a str,
    pub os: Os,
    pub install_dir: &'a str,
    pub chrome_hashes: &'a [String],
    /// RT2-03: SHA-256 of this machine's script hosts, hashed once at start. A process whose
    /// running file matches one is a script host whatever its name, so the block side still
    /// reads the script it runs from its command line.
    pub host_hashes: &'a [String],
}

/// One schedule enforcing under this input.
fn schedule_enforcing(s: &crate::model::Schedule, input: &PolicyInput) -> bool {
    if s.cancelled {
        return false;
    }
    match input.now {
        // A running allowance piece pauses this schedule only (other schedules on the same
        // list still enforce). With no trusted time the piece does not count (fail closed).
        Some(t) => {
            is_enforcing(s, t, input.boot_id)
                && !allowance_running(s, &input.state.allowance_use, t, input.boot_id)
        }
        // R26, R27 addendum: the saved `last_trusted` is a lower bound of the real time (the
        // service moves it on by awake time while offline); a timed block that ended by then is over.
        None => {
            now_unknown_enforcing(s, input.boot_id)
                && !crate::time::ended_by(s, input.state.last_trusted, input.boot_id)
        }
    }
}

/// Fail-closed enforcing test when trusted time is unknown (R26, R27): the schedule counts as
/// enforcing unless it is cancelled, or its restart boot id differs, or it is a test-mode block
/// (test mode never fail-closes; it can always be cancelled).
fn now_unknown_enforcing(s: &crate::model::Schedule, boot_id: &str) -> bool {
    !s.cancelled
        && !s.test_mode
        && match &s.end {
            EndRule::At { .. } => true,
            EndRule::UntilRestart { boot_id: saved } => saved == boot_id,
        }
}

/// The lists used by schedules that are enforcing under this input (unknown ids are dropped).
/// Public so the engine reuses the exact same helper for the arg-file hash sizes (RTF8).
pub fn enforcing_lists<'a>(input: &PolicyInput<'a>) -> Vec<&'a AppList> {
    let ids: Vec<&str> = input
        .state
        .schedules
        .iter()
        .filter(|s| schedule_enforcing(s, input))
        .map(|s| s.list_id.as_str())
        .collect();
    input
        .state
        .lists
        .iter()
        .filter(|l| ids.contains(&l.id.as_str()))
        .collect()
}

/// Decide one process. Rules in order:
/// 1. protection off, or no enforcing schedule: Allow.
/// 2. system exempt (R45): Allow.
/// 3. Task Manager / settings app with the switch on: Block.
/// 4. Chrome not allowed in settings: Block (R28, R29).
/// 5. any enforcing blocklist matches: Block.
/// 6. some enforcing allowlist does not match: Block.
/// 7. otherwise Allow.
pub fn decide(input: &PolicyInput, p: &ProcessInfo) -> Verdict {
    // 1. Protection off, or no enforcing schedule: Allow.
    if !input.state.settings.protection_on || !any_enforcing(input) {
        return Verdict::Allow;
    }
    // 2. System exempt (R45): Allow.
    if is_system_exempt(p, input.os, input.install_dir) {
        return Verdict::Allow;
    }
    let settings = &input.state.settings;
    // 3. Task Manager / settings app with the switch on: Block (R10, R11).
    if (settings.block_task_manager && is_task_manager(p, input.os))
        || (settings.block_settings && is_settings_app(p, input.os))
    {
        return Verdict::Block;
    }
    // 4. Chrome not allowed in settings: Block (R28, R29).
    if is_chrome(p, input.chrome_hashes, input.os)
        && !chrome_is_allowed(p, &settings.chrome_allowed, input.os)
    {
        return Verdict::Block;
    }
    let lists = enforcing_lists(input);
    // 5. Any enforcing blocklist matches: Block (R2, R17).
    if lists.iter().any(|l| {
        l.kind == ListKind::Block
            && l.apps
                .iter()
                .any(|e| block_entry_matches(e, p, input.os, input.host_hashes))
    }) {
        return Verdict::Block;
    }
    // 6. Some enforcing allowlist does not match: Block (R1, R17). An app is allowed only when
    // every enforcing allowlist allows it.
    let allow_lists: Vec<&&AppList> = lists.iter().filter(|l| l.kind == ListKind::Allow).collect();
    if !allow_lists.is_empty()
        && allow_lists
            .iter()
            .any(|l| !l.apps.iter().any(|e| allow_entry_matches(e, p, input.os)))
    {
        return Verdict::Block;
    }
    // 7. Otherwise Allow.
    Verdict::Allow
}

/// True when any schedule is enforcing now (for the status tab and notices).
pub fn any_enforcing(input: &PolicyInput) -> bool {
    input
        .state
        .schedules
        .iter()
        .any(|s| schedule_enforcing(s, input))
}
