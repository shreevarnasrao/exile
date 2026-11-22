//! The stricter-union decision (R1, R2, R17, R28, R10, R11, R45).

use crate::chrome::{chrome_is_allowed, is_chrome};
use crate::exempt::{
    is_essential_tool, is_onedrive_coauth, is_settings_app, is_system_exempt_in, is_task_manager,
    is_windowless_background,
};
use crate::matching::{
    allow_entry_matches_in, block_entry_matches_in, is_shared_folder_in, path_eq,
};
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
    /// The real Windows folder, read once by the Windows service (`GetSystemWindowsDirectoryW`,
    /// then `%SystemRoot%`); `model::DEFAULT_WINDOWS_DIR` when no platform is at hand. Unused
    /// on Linux.
    pub windows_dir: &'a str,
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
/// 2. system exempt or not enforceable (R45): Allow.
/// 3. Task Manager / settings app with the switch on: Block.
/// 4. Chrome not allowed in settings: Block (R28, R29).
/// 5. any enforcing blocklist matches: Block.
/// 6. some enforcing allowlist does not match: Block, except Task Manager and Settings
///    (their switches decide, R10, R11), and a windowless background process in a protected
///    Windows folder (R45 addendum, 21 Nov 2026). [`decide_all`] also keeps the windowless
///    children of a listed app open (Windows).
/// 7. otherwise Allow.
///
/// One process alone cannot show the R30 tie of a windowless helper to its blocked app; a
/// whole snapshot goes through [`decide_all`], which adds it.
pub fn decide(input: &PolicyInput, p: &ProcessInfo) -> Verdict {
    match decide_one(input, p) {
        Decision::Block | Decision::NotListed => Verdict::Block,
        Decision::Allow | Decision::Background | Decision::Listed => Verdict::Allow,
    }
}

/// One decision with its reason: `Background` is an Allow given only by the R45 addendum
/// (a windowless process in a protected folder that no allow list names).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Decision {
    Allow,
    Block,
    Background,
    /// Allowed because every enforcing allow list names it.
    Listed,
    /// Blocked only because an enforcing allow list does not name it.
    NotListed,
}

impl Decision {
    fn blocks(self) -> bool {
        matches!(self, Decision::Block | Decision::NotListed)
    }
}

fn decide_one(input: &PolicyInput, p: &ProcessInfo) -> Decision {
    // 1. Protection off, or no enforcing schedule: Allow.
    if !input.state.settings.protection_on || !any_enforcing(input) {
        return Decision::Allow;
    }
    // 2. System exempt, or a process the platform cannot act on (R45): Allow.
    if is_system_exempt_in(p, input.os, input.install_dir, input.windows_dir) {
        return Decision::Allow;
    }
    let settings = &input.state.settings;
    // Steps 3 and 4 hold during every real block, not during the Health check's test block
    // alone, which blocks only its own test app.
    let real_block = input
        .state
        .schedules
        .iter()
        .any(|s| !s.is_self_check() && schedule_enforcing(s, input));
    // 3. Task Manager / settings app with the switch on: Block (R10, R11).
    if real_block
        && ((settings.block_task_manager && is_task_manager(p, input.os))
            || (settings.block_settings && is_settings_app(p, input.os)))
    {
        return Decision::Block;
    }
    // 4. Chrome not allowed in settings: Block (R28, R29).
    if real_block
        && is_chrome(p, input.chrome_hashes, input.os)
        && !chrome_is_allowed(p, &settings.chrome_allowed, input.os)
    {
        return Decision::Block;
    }
    let lists = enforcing_lists(input);
    // 5. Any enforcing blocklist matches: Block (R2, R17).
    if lists.iter().any(|l| {
        l.kind == ListKind::Block
            && l.apps.iter().any(|e| {
                block_entry_matches_in(e, p, input.os, input.host_hashes, input.windows_dir)
            })
    }) {
        return Decision::Block;
    }
    // 6. Some enforcing allowlist does not match: Block (R1, R17). An app is allowed only when
    // every enforcing allowlist allows it. R45 addendum: a windowless process in a protected
    // Windows folder is a background part of the system or of an installed program.
    let allow_lists: Vec<&&AppList> = lists.iter().filter(|l| l.kind == ListKind::Allow).collect();
    if !allow_lists.is_empty() {
        if allow_lists.iter().all(|l| {
            l.apps
                .iter()
                .any(|e| allow_entry_matches_in(e, p, input.os, input.windows_dir))
        }) {
            return Decision::Listed;
        }
        // R10, R11 (21 Nov 2026): Task Manager and Settings follow their own switches only
        // (step 3). An allow list that does not name them does not close them.
        if is_task_manager(p, input.os) || is_settings_app(p, input.os) {
            return Decision::Allow;
        }
        // R1 addendum: Windows' own essential tools stay open, and so do their windowless
        // children (the programs a shell runs), as if the list named them.
        if is_essential_tool(p, input.os, input.windows_dir) {
            return Decision::Listed;
        }
        // R1 addendum (22 Nov 2026): OneDrive's signed FileCoAuth.exe helper stays open as
        // a background part, so R30 still closes it with a blocked parent or folder.
        if is_onedrive_coauth(p, input.os, input.windows_dir)
            || is_windowless_background(p, input.os, input.windows_dir, input.host_hashes)
        {
            return Decision::Background;
        }
        return Decision::NotListed;
    }
    // 7. Otherwise Allow.
    Decision::Allow
}

/// Decide a whole snapshot, one verdict per process in the same order. Like [`decide`], plus
/// R30 for the R45 addendum: a windowless background process still goes with a blocked app
/// when its parent is blocked (also through a chain of such processes), or when it runs from
/// the blocked app's own install folder or below it (not a shared folder such as Program
/// Files itself). So the helpers of a blocked app that share its install path stay blocked.
pub fn decide_all(input: &PolicyInput, procs: &[ProcessInfo]) -> Vec<Verdict> {
    let mut decisions: Vec<Decision> = procs.iter().map(|p| decide_one(input, p)).collect();
    // `freed[i]`: process i became Listed only as the windowless child of a listed app. The
    // R30 folder tie below still holds for it (R45 addendum).
    let freed = free_listed_children(input, procs, &mut decisions);
    if !decisions.contains(&Decision::Background) && !freed.contains(&true) {
        return decisions.into_iter().map(to_verdict).collect();
    }
    let blocked_folders: Vec<String> = procs
        .iter()
        .zip(&decisions)
        .filter(|(_, d)| d.blocks())
        .filter_map(|(p, _)| private_folder(&p.path, input))
        .collect();
    // A blocked parent passes its block to a background child; a newly blocked child passes
    // it on, so the loop runs until nothing changes (at most once per process).
    loop {
        let blocked_pids: Vec<u32> = procs
            .iter()
            .zip(&decisions)
            .filter(|(_, d)| d.blocks())
            .map(|(p, _)| p.pid)
            .collect();
        let mut changed = false;
        for ((p, d), was_freed) in procs.iter().zip(decisions.iter_mut()).zip(&freed) {
            let freed_child = *was_freed && *d == Decision::Listed;
            if *d != Decision::Background && !freed_child {
                continue;
            }
            // R1 addendum (22 Nov 2026): OneDrive's signed FileCoAuth.exe shares its version
            // folder with OneDrive's other programs, which an allow list closes; the folder
            // tie would close it with them. Only a blocked parent closes it.
            let in_blocked_folder = !is_onedrive_coauth(p, input.os, input.windows_dir)
                && blocked_folders
                    .iter()
                    .any(|f| under_folder(&p.path, f, input));
            let blocked_parent = !freed_child && p.ppid != p.pid && blocked_pids.contains(&p.ppid);
            if in_blocked_folder || blocked_parent {
                *d = Decision::Block;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    decisions.into_iter().map(to_verdict).collect()
}

/// Windows, allow lists (21 Nov 2026): a windowless process started by an app the allow
/// lists name (also through a chain of such processes) is part of that app: the shells, git
/// and build tools an allowed editor runs. It stays open. A child that shows a window is an
/// app of its own and still closes, and a block list still closes what it names (step 5
/// decided that). Linux has no window data in v1, so there every child stays enforced.
/// Returns which processes it freed.
fn free_listed_children(
    input: &PolicyInput,
    procs: &[ProcessInfo],
    decisions: &mut [Decision],
) -> Vec<bool> {
    let mut freed = vec![false; procs.len()];
    if input.os != Os::Windows || !decisions.contains(&Decision::Listed) {
        return freed;
    }
    loop {
        let listed: Vec<u32> = procs
            .iter()
            .zip(decisions.iter())
            .filter(|(_, d)| **d == Decision::Listed)
            .map(|(p, _)| p.pid)
            .collect();
        let mut changed = false;
        for ((p, d), f) in procs.iter().zip(decisions.iter_mut()).zip(freed.iter_mut()) {
            if matches!(*d, Decision::NotListed | Decision::Background)
                && !p.has_window
                && p.ppid != p.pid
                && listed.contains(&p.ppid)
            {
                *d = Decision::Listed;
                *f = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    freed
}

/// The path separators of `os`: both on Windows, `/` on Linux.
fn separators(os: Os) -> &'static [char] {
    const WINDOWS: &[char] = &['\\', '/'];
    const LINUX: &[char] = &['/'];
    match os {
        Os::Windows => WINDOWS,
        Os::Linux => LINUX,
    }
}

fn to_verdict(d: Decision) -> Verdict {
    match d {
        Decision::Block | Decision::NotListed => Verdict::Block,
        Decision::Allow | Decision::Background | Decision::Listed => Verdict::Allow,
    }
}

/// The install folder of a blocked app for the R30 tie: the folder of its exe, `None` when
/// that folder is shared (DECISIONS.md: a shared folder does not group).
fn private_folder(path: &str, input: &PolicyInput) -> Option<String> {
    let sep = separators(input.os);
    let folder = &path[..path.rfind(sep)?];
    if folder.is_empty() || is_shared_folder_in(folder, input.os, input.windows_dir) {
        return None;
    }
    Some(folder.to_string())
}

/// True when `path` lies in `folder` or below it, compared the way the matching compares
/// paths (case-insensitive with either separator on Windows).
fn under_folder(path: &str, folder: &str, input: &PolicyInput) -> bool {
    let sep = separators(input.os);
    let mut dir = path;
    while let Some(i) = dir.rfind(sep) {
        dir = &dir[..i];
        if dir.is_empty() {
            return false;
        }
        if path_eq(dir, folder, input.os) {
            return true;
        }
    }
    false
}

/// True when any schedule is enforcing now (for the status tab and notices).
pub fn any_enforcing(input: &PolicyInput) -> bool {
    input
        .state
        .schedules
        .iter()
        .any(|s| schedule_enforcing(s, input))
}
