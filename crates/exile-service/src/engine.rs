//! The engine (T19): trusted time, the tick loop, the blocking decisions' OS actions, state
//! transitions as notification events (R14), and the tampered flag (R35).
//!
//! No OS calls here. Everything OS-specific comes through the `Platform` trait, so every test in
//! this file runs on any machine against a `FakePlatform`.

#![allow(dead_code)] // used by the pipe server and the runner loop (T19, T23)

use std::collections::{BTreeMap, BTreeSet};

use exile_core::enforce::{self, Action};
use exile_core::exempt::{in_protected_folder_windows, is_system_exempt_in};
use exile_core::ipc;
use exile_core::lock;
use exile_core::matching::path_eq;
use exile_core::model::{
    AppEntry, BlockAction, EndRule, ListKind, Millis, Os, ProcessInfo, Schedule, State,
    SESSION_UNKNOWN,
};
use exile_core::policy::{enforcing_lists, PolicyInput};
use exile_core::schedule;
use exile_core::time::{self, Anchor};

use crate::platform::api::Platform;
use crate::store::{LoadResult, Store};

/// Trusted time must be refreshed at least this often on the monotonic clock (R24).
const REFRESH_MS: Millis = 600_000;
/// A monotonic jump of more than this between two ticks means the machine woke up (R27).
const JUMP_MS: Millis = 30_000;
/// The trusted instant is saved to the store about once a minute (R27).
const SAVE_PERIOD_MS: Millis = 60_000;
/// At most 50 recent apps are kept (R3).
const MAX_RECENT: usize = 50;
/// Part 2 (Micromanager parity): the last 20 closed or minimized apps, in memory only.
const MAX_RECENT_BLOCKED: usize = 20;
/// Service finding 7 (22 Nov 2026): an app file that comes back after each close (a helper
/// its parent relaunches every second) is still closed every time, but it gets at most one
/// "Recently blocked" row and one `AppBlocked` per this span, so the journal, the notice and
/// the blocked card do not repeat all day.
pub const BLOCKED_EVENT_EVERY_MS: i64 = 60_000;
/// R38: while idle the process snapshot is taken at most every 5 s instead of every tick; the
/// recent-apps list (R3) then follows the same 5 s rhythm.
const IDLE_SNAPSHOT_MS: Millis = 5_000;
/// A window report older than this no longer counts (the user-session part reports every
/// second; a few missed reports are fine, a stopped reporter is not).
pub const WINDOW_REPORT_MAX_AGE_MS: i64 = 5_000;
/// R45 addendum (22 Nov 2026): for this long after the service starts taking window reports,
/// a session that has sent no report yet does not fail closed for the protected folders: its
/// processes there count as windowless, so the allow-list background rule keeps the
/// protected helpers open until the desktop part is up. Everything else stays enforced.
pub const START_GRACE_MS: i64 = 30_000;
/// The desktop part of the app on Windows: the only program whose window reports count
/// (R45 addendum, 22 Nov 2026). It must run from Exile's own install folder.
pub const UI_EXE_WINDOWS: &str = "exile.exe";
/// R12 addendum (22 Nov 2026): a minimize the desktop part has not picked up within this time
/// is a close. The desktop part reports about every second, so a live one always picks it up.
pub const MINIMIZE_HANDOFF_MS: i64 = 3_000;
const _: () = assert!(
    MINIMIZE_HANDOFF_MS < WINDOW_REPORT_MAX_AGE_MS,
    "a minimize nobody picks up must close before the window report goes stale"
);
/// R12 addendum (22 Nov 2026, new-app grace): with the Minimize setting and window reports on,
/// a blocked process the engine first saw less than this long ago and that has no window in
/// the report yet is left alone for now. A just-started app shows its window a moment after
/// its process starts, and the desktop part reports about every second; without the grace
/// every app opened during a Minimize block was closed at once. After the grace a process
/// that still has no window closes (fail closed).
pub const NEW_APP_WINDOW_GRACE_MS: i64 = 3_000;
const _: () = assert!(
    NEW_APP_WINDOW_GRACE_MS < WINDOW_REPORT_MAX_AGE_MS,
    "a new app with no window must close before a report could go stale"
);
/// R38: a schedule that starts within this horizon keeps the snapshot on every tick, so a block
/// that starts is enforced on the first tick after it (R12: kill within 1 s). RT7L-04: the
/// horizon must cover a whole idle-snapshot span, so a start can never sit inside a fresh
/// idle window the snapshot cadence has not walked through yet.
const START_LOOKAHEAD_MS: Millis = IDLE_SNAPSHOT_MS + 1_000;
const _: () = assert!(
    START_LOOKAHEAD_MS >= IDLE_SNAPSHOT_MS,
    "the start lookahead must cover the idle snapshot cadence"
);

/// One notification-worthy change. The runner shows a notice only when the matching notify flag
/// is on (R14); the event is emitted either way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    BlockStarted {
        id: String,
    },
    BlockEnded {
        id: String,
    },
    BreakStarted {
        id: String,
    },
    BreakEnded {
        id: String,
    },
    AllowanceStarted {
        id: String,
    },
    AllowanceEnded {
        id: String,
    },
    /// An app was closed or minimized (part 2). One per pid, at its first close.
    AppBlocked {
        name: String,
        path: String,
    },
    TimeSynced,
    Tampered,
}

/// What a tick's process snapshot must be taken with (see [`Engine::snapshot_request`]): the
/// arg-file switch and the RTF8 hash sizes, as `Platform::set_arg_files` takes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRequest {
    pub arg_files: bool,
    pub hash_sizes: Vec<u64>,
    pub hash_any: bool,
}

/// Who is at the other end of the pipe, as the transport read it from the OS when the client
/// connected, never from the request itself (R45 addendum, 22 Nov 2026). Windows fills both
/// fields; the Linux socket leaves them empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    /// The client's image path (long form), when Windows gave it.
    pub path: Option<String>,
    /// The client's session id, when Windows gave it.
    pub session: Option<u32>,
}

/// Why a window report was refused (R45 addendum, 22 Nov 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportRefused {
    /// The caller is not `exile.exe` in Exile's install folder.
    NotTheApp,
    /// The caller's session is unknown or session 0 (no user desktop there).
    NoSession,
}

impl std::fmt::Display for ReportRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ReportRefused::NotTheApp => "only the Exile app may report windows",
            ReportRefused::NoSession => "window reports need a user session",
        })
    }
}

/// The enforcing state machine: state + trusted time + the platform's answers.
pub struct Engine<P: Platform> {
    pub platform: P,
    pub state: State,
    anchor: Option<Anchor>,
    pub(crate) store: Store,
    /// True when the store reported a tampered state on open (R35). Loosening changes are refused
    /// until the session ends.
    pub(crate) tampered: bool,
    install_dir: String,
    /// The real Windows folder, read once in `new` from the platform (unused on Linux).
    windows_dir: String,
    chrome_hashes: Vec<String>,
    /// RT2-03: SHA-256 of this machine's script hosts (interpreters and the Linux ELF
    /// loader), hashed once in `new`. A renamed host is still known by its content.
    host_hashes: Vec<String>,
    /// Monotonic time of the last tick; -1 before the first tick.
    last_tick_mono: i64,
    /// Set by `tick` when the monotonic clock jumped (resume from sleep); cleared by `set_anchor`.
    resync_due: bool,
    /// Schedule ids whose block was running at the last tick, for the event transitions (R14).
    prev_enforcing: BTreeSet<String>,
    /// Schedule ids that were in a break at the last tick.
    prev_break: BTreeSet<String>,
    prev_allowance: BTreeSet<String>,
    /// Monotonic time of the last periodic save of `last_trusted`.
    last_saved_trusted: i64,
    /// The awake-clock reading at which `state.last_trusted` was last set in this process, or
    /// the reading at start (R26, R27 addendum). Awake time after it is not yet in the bound.
    awake_saved: i64,
    /// Part 2: the apps closed or minimized recently, newest first, at most 20, in memory
    /// only — never in the saved state. The pid rides with the row, so one pid is one row.
    recent_blocked: Vec<(u32, ipc::BlockedApp)>,
    /// Service finding 7: the monotonic time of the last `AppBlocked` per app file (the path,
    /// or the name when the path is unknown). Entries older than
    /// [`BLOCKED_EVENT_EVERY_MS`] are dropped, so the map stays small.
    last_blocked_event: BTreeMap<String, i64>,
    /// R38: the boot id, read once in `new`. A boot id cannot change while the process lives
    /// (R8), so every later use in the engine reads this field, not the platform.
    boot_id: String,
    /// R38: monotonic time of the last process snapshot; -1 before the first. While idle the
    /// snapshot waits until 5 s have passed; enforcing ticks always snapshot.
    last_snapshot_mono: i64,
    /// Windows: the service runs in session 0 and sees none of the user's windows, so the
    /// windows come from the user-session part of the app ([`Engine::report_windows`]).
    /// While on, a snapshot takes `has_window` from the latest report of the process's own
    /// session; with no fresh report every process counts as windowed, so the allow-list
    /// background rule exempts nothing (except in the start grace, [`START_GRACE_MS`]).
    window_reports_on: bool,
    /// The awake time ([`Engine::window_clock`]) when reports were turned on: the start grace counts from it.
    window_reports_since: i64,
    /// Per session: the awake time and the pids of that session's latest accepted report.
    window_reports: BTreeMap<u32, (i64, BTreeSet<u32>)>,
    /// R12 addendum (22 Nov 2026): with window reports on, session 0 cannot minimize the
    /// user's windows, so the desktop part does it. The pids to minimize wait here, with the
    /// awake time each was first asked for and the pid's session, until the next report
    /// from that session takes them.
    minimize_queue: BTreeMap<u32, (i64, u32)>,
    /// The pids the desktop part could not minimize (no window it could find). They close.
    minimize_refused: BTreeSet<u32>,
    /// R12 addendum (22 Nov 2026, new-app grace): the awake time each pid of the
    /// snapshots was first seen, while window reports are on. A pid that leaves the snapshot
    /// leaves the map, so it holds at most one entry per running process.
    first_seen: BTreeMap<u32, i64>,
    /// R47: the dev-only fixture scope. From `dev_scope_from_env`, settable by tests.
    #[cfg(feature = "dev-escape")]
    scope: Option<String>,
}

impl<P: Platform> Engine<P> {
    /// Build the engine from what the store loaded. `Tampered` starts from `State::default()` with
    /// the tampered flag on (R35).
    pub fn new(mut platform: P, store: Store, load: LoadResult, install_dir: &str) -> Engine<P> {
        let (state, tampered) = match load {
            LoadResult::Fresh => (State::default(), false),
            LoadResult::Loaded(state) => (state, false),
            LoadResult::Tampered => (State::default(), true),
        };
        let chrome_hashes = platform.chrome_hashes();
        let boot_id = platform.boot_id();
        let windows_dir = platform.windows_dir();
        let awake_saved = platform.awake_ms();
        // Unit tests keep an empty list so fake platforms are unaffected; a real build
        // hashes the host files on disk once, right here.
        #[cfg(test)]
        let host_hashes: Vec<String> = Vec::new();
        #[cfg(not(test))]
        let host_hashes = host_hashes_on_disk(platform.os());
        #[cfg(feature = "dev-escape")]
        let engine = Engine {
            platform,
            state,
            anchor: None,
            store,
            tampered,
            install_dir: install_dir.to_string(),
            windows_dir,
            chrome_hashes,
            host_hashes,
            last_tick_mono: -1,
            resync_due: false,
            prev_enforcing: BTreeSet::new(),
            prev_break: BTreeSet::new(),
            prev_allowance: BTreeSet::new(),
            last_saved_trusted: 0,
            awake_saved,
            recent_blocked: Vec::new(),
            last_blocked_event: BTreeMap::new(),
            boot_id,
            last_snapshot_mono: -1,
            window_reports_on: false,
            window_reports_since: 0,
            window_reports: BTreeMap::new(),
            minimize_queue: BTreeMap::new(),
            minimize_refused: BTreeSet::new(),
            first_seen: BTreeMap::new(),
            scope: dev_scope_from_env(),
        };
        #[cfg(not(feature = "dev-escape"))]
        let engine = Engine {
            platform,
            state,
            anchor: None,
            store,
            tampered,
            install_dir: install_dir.to_string(),
            windows_dir,
            chrome_hashes,
            host_hashes,
            last_tick_mono: -1,
            resync_due: false,
            prev_enforcing: BTreeSet::new(),
            prev_break: BTreeSet::new(),
            prev_allowance: BTreeSet::new(),
            last_saved_trusted: 0,
            awake_saved,
            recent_blocked: Vec::new(),
            last_blocked_event: BTreeMap::new(),
            boot_id,
            last_snapshot_mono: -1,
            window_reports_on: false,
            window_reports_since: 0,
            window_reports: BTreeMap::new(),
            minimize_queue: BTreeMap::new(),
            minimize_refused: BTreeSet::new(),
            first_seen: BTreeMap::new(),
        };
        engine
    }

    /// R47: set the dev-only test scope (the folder prefix the engine acts on). Release builds and
    /// feature-less builds have no scope at all; the env-var wiring lives in `dev_scope_from_env`.
    #[cfg(feature = "dev-escape")]
    pub fn set_scope(&mut self, scope: Option<String>) {
        self.scope = scope;
    }

    /// Trusted now (R24, R25, R27): the anchor plus monotonic elapsed, floored by the last trusted
    /// instant ever saved. `None` while there is no anchor for this boot.
    pub(crate) fn trusted_now(&self) -> Option<Millis> {
        time::now(
            self.anchor.as_ref(),
            self.platform.mono_ms(),
            &self.boot_id,
            self.state.last_trusted,
        )
    }

    /// Store a freshly combined time anchor. Bumps `state.last_trusted` upward and saves it; a
    /// failed save keeps the in-memory value, the periodic save retries soon. Emits `TimeSynced`
    /// when trusted time becomes available (it was not available at this call).
    pub fn set_anchor(&mut self, a: Anchor) -> Vec<Event> {
        let before = self.trusted_now();
        self.anchor = Some(a);
        self.resync_due = false;
        let now = self.trusted_now();
        let mut events = Vec::new();
        if before.is_none() && now.is_some() {
            events.push(Event::TimeSynced);
        }
        self.save_time(now);
        events
    }

    /// R26, R27 addendum: with trusted time unknown, move `state.last_trusted` on to the lower
    /// bound (the saved instant plus the awake time since), in memory. Trusted time wins: with
    /// an anchor nothing moves here. A bad reading moves nothing.
    fn advance_bound(&mut self, now: Option<Millis>) {
        if now.is_some() {
            return;
        }
        let awake = self.platform.awake_ms();
        let Some(bound) = time::lower_bound(self.state.last_trusted, self.awake_saved, awake)
        else {
            return;
        };
        self.state.last_trusted = Some(bound);
        self.awake_saved = awake;
    }

    /// Save the time facts (R27): with trusted time, `last_trusted` only ever upward; without,
    /// the lower bound (R26, R27 addendum). A failed save keeps the trusted value out of memory,
    /// the periodic save retries soon; the bound stays in memory, it is true either way.
    fn save_time(&mut self, now: Option<Millis>) {
        match now {
            Some(t) => {
                if self.state.last_trusted.is_some_and(|old| old >= t) {
                    return;
                }
                let old = (self.state.last_trusted, self.awake_saved);
                self.state.last_trusted = Some(t);
                self.awake_saved = self.platform.awake_ms();
                if self.store.save(&self.state).is_err() {
                    (self.state.last_trusted, self.awake_saved) = old;
                }
            }
            None => {
                self.advance_bound(None);
                if self.state.last_trusted.is_some() {
                    let _ = self.store.save(&self.state);
                }
            }
        }
    }

    /// Save the time facts once more before the service stops (shutdown, SCM stop, SIGTERM), so
    /// the awake time since the last periodic save is kept (R26, R27 addendum).
    pub fn save_time_on_stop(&mut self) {
        let now = self.trusted_now();
        self.save_time(now);
    }

    /// True when the runner must refresh trusted time (R24, R27): no anchor for this boot, the
    /// last refresh more than 10 minutes ago on the monotonic clock, or more than 30 s of
    /// monotonic time since the last tick (resume from sleep). Call before the next tick.
    pub fn needs_time(&self) -> bool {
        let mono = self.platform.mono_ms();
        let Some(anchor) = &self.anchor else {
            return true;
        };
        if anchor.boot_id != self.boot_id {
            return true;
        }
        if mono - anchor.mono > REFRESH_MS {
            return true;
        }
        // A jump between two ticks: sleep or hibernate, never the PC clock (R27).
        // A jump between two ticks (sleep or hibernate, never the PC clock, R27). `tick` records it,
        // because the time thread polls less often than the tick runs.
        self.resync_due || (self.last_tick_mono >= 0 && mono - self.last_tick_mono > JUMP_MS)
    }

    /// One loop step: snapshot, plan, act, update the recent list, emit events on transitions,
    /// and save the trusted instant about once a minute. Never reads SystemTime (R25). The
    /// snapshot comes from this engine's own platform; the services take it outside the
    /// engine lock instead, through [`Engine::snapshot_request`] and [`Engine::tick_with`].
    pub fn tick(&mut self) -> Vec<Event> {
        let procs = self.snapshot_request().map(|req| {
            self.platform
                .set_arg_files(req.arg_files, &req.hash_sizes, req.hash_any);
            self.platform.snapshot()
        });
        self.tick_with(procs)
    }

    /// The clock of every window-report time (the report age, the start grace, the minimize
    /// hand-off and the new-app grace): awake time, which stops while the computer sleeps.
    /// 9 Dec 2026: on `mono_ms` (Windows `GetTickCount64`, which counts sleep) the last report
    /// before a sleep looked hours old at the first tick after waking, so every process counted
    /// as windowed until the desktop part reported again, and the allow list closed the
    /// touchpad, audio and graphics helpers. Nothing runs while the computer sleeps, so the
    /// report is as fresh as the awake time since it says; a stopped desktop part still fails
    /// closed after [`WINDOW_REPORT_MAX_AGE_MS`] of awake time.
    fn window_clock(&self) -> i64 {
        self.platform.awake_ms()
    }

    /// Take `has_window` from the user session's window reports from now on (Windows service).
    /// The start grace ([`START_GRACE_MS`]) counts from this call.
    pub fn use_window_reports(&mut self) {
        self.window_reports_on = true;
        self.window_reports_since = self.window_clock();
    }

    /// For the Health section: whether reports are on, and the age of the newest one (ms).
    pub fn window_health(&self) -> (bool, Option<i64>) {
        let awake = self.window_clock();
        let age = self
            .window_reports
            .values()
            .map(|(at, _)| (awake - *at).max(0))
            .min();
        (self.window_reports_on, age)
    }

    /// A window report from the desktop part (R45 and R12 addenda, 22 Nov 2026): `pids` own a
    /// visible top-level window on the caller's desktop now; `minimize_failed` are pids it was
    /// asked to minimize last time and found no window for. The answer is the pids of the
    /// caller's session that it must minimize now; they leave the queue, and the next tick
    /// asks again while the block still wants them minimized.
    ///
    /// Only `exile.exe` in Exile's install folder, in a user session, may report, and a
    /// report counts only for the processes of the caller's own session: any other caller is
    /// refused and changes nothing, so a lying client cannot make windowed apps look
    /// windowless. An empty window list is accepted but does not refresh that session's last
    /// report: a real desktop always has at least the taskbar, so "no windows" is a broken or
    /// lying reporter, and the session then fails closed once its last good report is 5 s old.
    pub fn report_windows(
        &mut self,
        pids: Vec<u32>,
        minimize_failed: Vec<u32>,
        caller: &Caller,
    ) -> Result<Vec<u32>, ReportRefused> {
        if !self.is_ui_exe(caller.path.as_deref()) {
            return Err(ReportRefused::NotTheApp);
        }
        let session = match caller.session {
            Some(s) if s != 0 && s != SESSION_UNKNOWN => s,
            _ => return Err(ReportRefused::NoSession),
        };
        if !pids.is_empty() {
            let at = self.window_clock();
            self.window_reports
                .insert(session, (at, pids.into_iter().collect()));
        }
        self.minimize_refused.extend(minimize_failed);
        let mine: Vec<u32> = self
            .minimize_queue
            .iter()
            .filter(|(_, (_, s))| *s == session)
            .map(|(pid, _)| *pid)
            .collect();
        for pid in &mine {
            self.minimize_queue.remove(pid);
        }
        Ok(mine)
    }

    /// The pids of `session`'s latest window report, when it is at most
    /// [`WINDOW_REPORT_MAX_AGE_MS`] old.
    fn fresh_window_report(&self, session: u32, awake: i64) -> Option<&BTreeSet<u32>> {
        match self.window_reports.get(&session) {
            Some((at, pids)) if awake >= *at && awake - *at <= WINDOW_REPORT_MAX_AGE_MS => {
                Some(pids)
            }
            _ => None,
        }
    }

    /// True when `path` is the desktop app in Exile's install folder (Windows only; the
    /// Linux service takes no window reports).
    fn is_ui_exe(&self, path: Option<&str>) -> bool {
        let Some(path) = path else {
            return false;
        };
        if self.platform.os() != Os::Windows {
            return false;
        }
        let dir = self.install_dir.trim_end_matches(['\\', '/']);
        if dir.is_empty() {
            return false;
        }
        let ui = format!("{dir}\\{UI_EXE_WINDOWS}");
        path_eq(path, &ui, Os::Windows)
    }

    /// Set `has_window` from the latest report of each process's session when reports are on.
    /// A fresh report (at most [`WINDOW_REPORT_MAX_AGE_MS`] old) decides. A session with no
    /// report yet, within [`START_GRACE_MS`] of the start, counts its protected-folder
    /// processes windowless and every other process windowed. Otherwise (a stale report, or
    /// none after the grace) every process counts as windowed (fail closed).
    fn apply_window_report(&self, procs: &mut [ProcessInfo], awake: i64) {
        if !self.window_reports_on {
            return;
        }
        let in_grace = awake >= self.window_reports_since
            && awake - self.window_reports_since < START_GRACE_MS;
        for p in procs.iter_mut() {
            p.has_window = match self.fresh_window_report(p.session, awake) {
                Some(pids) => pids.contains(&p.pid),
                None if in_grace && !self.window_reports.contains_key(&p.session) => {
                    !in_protected_folder_windows(&p.path, &self.windows_dir)
                }
                None => true,
            };
        }
    }

    /// R12: minimize a windowed app; when it has no window, close it. Without window reports
    /// (Linux, tests) the platform minimizes. With them (the Windows service in session 0,
    /// which cannot touch the user's windows) the pid is queued for the desktop part, which
    /// minimizes it on its next report. It closes instead when there is no fresh report (no
    /// desktop part to do it), when the desktop part found no window for it, or when the
    /// desktop part has not picked it up within [`MINIMIZE_HANDOFF_MS`]: fail closed.
    fn minimize_or_close(&mut self, pid: u32, session: u32, awake: i64) -> bool {
        if !self.window_reports_on {
            return self.platform.minimize(pid) || self.platform.kill(pid);
        }
        // Only the desktop part of the pid's own session can minimize it (R45 addendum).
        let handed_over = self.fresh_window_report(session, awake).is_some()
            && !self.minimize_refused.contains(&pid)
            && awake - self.minimize_queue.entry(pid).or_insert((awake, session)).0
                <= MINIMIZE_HANDOFF_MS;
        if handed_over {
            return true;
        }
        self.minimize_queue.remove(&pid);
        self.platform.kill(pid)
    }

    /// Keep the first-seen time of each pid in `procs` (window reports on only); pids that
    /// are gone are dropped, so a reused pid starts over.
    fn note_first_seen(&mut self, procs: &[ProcessInfo], awake: i64) {
        if !self.window_reports_on {
            return;
        }
        let live: BTreeSet<u32> = procs.iter().map(|p| p.pid).collect();
        self.first_seen.retain(|pid, _| live.contains(pid));
        for pid in live {
            self.first_seen.entry(pid).or_insert(awake);
        }
    }

    /// R12 addendum (22 Nov 2026, new-app grace): true when the close of `pid` waits this
    /// tick: the setting is Minimize, window reports are on, the report shows no window for
    /// it yet, and the engine first saw it less than [`NEW_APP_WINDOW_GRACE_MS`] ago. The
    /// Close setting and Linux (no reports) close at once as before.
    fn window_may_still_come(&self, pid: u32, procs: &[ProcessInfo], awake: i64) -> bool {
        if !self.window_reports_on || self.state.settings.action != BlockAction::Minimize {
            return false;
        }
        let windowless = procs.iter().any(|p| p.pid == pid && !p.has_window);
        let new = self
            .first_seen
            .get(&pid)
            .is_some_and(|at| awake >= *at && awake - *at < NEW_APP_WINDOW_GRACE_MS);
        windowless && new
    }

    /// The first half of a tick: `Some` when this tick needs a process snapshot, with the
    /// arg-file settings it must be taken with; `None` while idle inside the 5 s idle cadence
    /// (R38). The caller takes the snapshot with no engine lock held, so a pipe request never
    /// waits for a snapshot, and then calls [`Engine::tick_with`].
    pub fn snapshot_request(&mut self) -> Option<SnapshotRequest> {
        let mono = self.platform.mono_ms();
        let now = self.trusted_now();
        let boot_id = self.boot_id.clone();
        // Offline, the lower bound moves first (R26, R27 addendum), as in `tick_with`: the
        // idle test below reads it.
        self.advance_bound(now);
        // The allowance pieces close first, so a used-up allowance asks for a snapshot now.
        self.allowance_housekeeping(now, &boot_id);
        // R38: while idle (nothing enforcing or in a break, and none starting within the
        // start lookahead) the process snapshot waits until 5 s have passed; the recent-apps
        // list (R3) follows. An enforcing or about-to-enforce tick snapshots every time
        // (R1, R2, R12), so the tick that sees a block start acts at once.
        let idle = self.idle_now(now);
        let due = !idle
            || self.last_snapshot_mono < 0
            || mono - self.last_snapshot_mono >= IDLE_SNAPSHOT_MS;
        if !due {
            return None;
        }
        // RTF8 (RT4L-01): the sizes of the enforcing block entries gate the arg-file
        // hashing: a named file is hashed only when its size equals a blocked entry's size,
        // since equal hashes need equal sizes; `hash_any` set means some such entry has no
        // known size, so every named file of at most 32 MiB is hashed as before.
        let (hash_sizes, hash_any) = self.arg_hash_sizes(now, &boot_id);
        Some(SnapshotRequest {
            arg_files: !idle,
            hash_sizes,
            hash_any,
        })
    }

    /// The second half of a tick: plan and act on `procs` (the snapshot that
    /// [`Engine::snapshot_request`] asked for, or `None` when it asked for none), update the
    /// recent list, emit events on transitions, and save the trusted instant about once a
    /// minute.
    pub fn tick_with(&mut self, procs: Option<Vec<ProcessInfo>>) -> Vec<Event> {
        let mono = self.platform.mono_ms();
        let awake = self.window_clock();
        let first_tick = self.last_tick_mono < 0;
        if !first_tick && mono - self.last_tick_mono > JUMP_MS {
            self.resync_due = true;
        }
        self.last_tick_mono = mono;

        let mut events = Vec::new();
        if first_tick && self.tampered {
            events.push(Event::Tampered);
        }

        let boot_id = self.boot_id.clone();
        let now = self.trusted_now();
        self.advance_bound(now);

        // Allowance: close used-up pieces and drop rows of ended occurrences before the plan,
        // so a used-up allowance enforces in this very tick.
        self.allowance_housekeeping(now, &boot_id);
        self.prune_ended(now, &boot_id);

        let snapshot_due = procs.is_some();
        let procs: Vec<ProcessInfo> = match procs {
            Some(mut procs) => {
                self.apply_scope(&mut procs);
                self.apply_window_report(&mut procs, awake);
                self.note_first_seen(&procs, awake);
                self.last_snapshot_mono = mono;
                procs
            }
            None => Vec::new(),
        };

        if snapshot_due {
            let actions = {
                let input = self.policy_input(now, &boot_id);
                enforce::plan(&input, &procs)
            };
            // Fix 3 (21 Nov 2026): only an action that worked counts. A kill Windows refused
            // (pid 0 or 4, a protected process) is no close, so it gets no "Recently blocked"
            // row and no notice; the next tick tries again.
            let mut done: Vec<Action> = Vec::new();
            for action in &actions {
                let worked = match action {
                    Action::Minimize(pid) => {
                        let session = procs
                            .iter()
                            .find(|p| p.pid == *pid)
                            .map_or(SESSION_UNKNOWN, |p| p.session);
                        self.minimize_or_close(*pid, session, awake)
                    }
                    Action::Kill(pid) if self.window_may_still_come(*pid, &procs, awake) => {
                        continue;
                    }
                    Action::Kill(pid) => self.platform.kill(*pid),
                };
                if worked {
                    done.push(*action);
                }
            }
            // A queued minimize the plan no longer asks for (the block ended, the app was
            // closed or exited) is dropped, so the desktop part never minimizes it late; a
            // refusal is kept only while its pid still runs.
            let wanted: BTreeSet<u32> = actions
                .iter()
                .filter_map(|a| match a {
                    Action::Minimize(pid) => Some(*pid),
                    Action::Kill(_) => None,
                })
                .collect();
            self.minimize_queue.retain(|pid, _| wanted.contains(pid));
            self.minimize_refused
                .retain(|pid| procs.iter().any(|p| p.pid == *pid));

            let os = self.platform.os();
            self.update_recent(&procs, os);
            // Part 2: remember what was closed or minimized, one row per pid, and fire one
            // AppBlocked per pid new to the list.
            self.record_blocked(&done, &procs, now, mono, &mut events);
        }

        // Events fire on set transitions, flags or not; the runner checks the notify flags (R14).
        // A running break does not end the block (R9), so block events follow the occurrence.
        let active = self.active_ids(now, &boot_id);
        let in_break = self.break_ids(now);
        for id in active.difference(&self.prev_enforcing) {
            events.push(Event::BlockStarted { id: id.clone() });
        }
        for id in self.prev_enforcing.difference(&active) {
            events.push(Event::BlockEnded { id: id.clone() });
        }
        for id in in_break.difference(&self.prev_break) {
            events.push(Event::BreakStarted { id: id.clone() });
        }
        for id in self.prev_break.difference(&in_break) {
            events.push(Event::BreakEnded { id: id.clone() });
        }
        let allowance = self.allowance_ids(now, &boot_id);
        for id in allowance.difference(&self.prev_allowance) {
            events.push(Event::AllowanceStarted { id: id.clone() });
        }
        for id in self.prev_allowance.difference(&allowance) {
            events.push(Event::AllowanceEnded { id: id.clone() });
        }
        self.prev_enforcing = active;
        self.prev_break = in_break;
        self.prev_allowance = allowance;

        self.periodic_save(mono, now);
        events
    }

    /// The current status for the UI (R34): locked, enforcing and break ids, time health.
    pub fn status(&self) -> ipc::Status {
        let now = self.trusted_now();
        ipc::Status {
            state: self.state.clone(),
            trusted_now: now,
            locked: lock::is_locked(&self.state, now, &self.boot_id)
                || (self.tampered && !self.state.schedules.is_empty()),
            enforcing_ids: self.active_ids(now, &self.boot_id).into_iter().collect(),
            in_break_ids: self.break_ids(now).into_iter().collect(),
            time_ok: now.is_some(),
            tampered: self.tampered,
            allowance: self.allowance_views(now),
            recent_blocked: self
                .recent_blocked
                .iter()
                .map(|(_, row)| row.clone())
                .collect(),
        }
    }

    /// Schedule ids whose allowance piece runs now (no trusted time: none, fail closed).
    fn allowance_ids(&self, now: Option<Millis>, boot_id: &str) -> BTreeSet<String> {
        let Some(t) = now else {
            return BTreeSet::new();
        };
        self.state
            .schedules
            .iter()
            .filter(|s| schedule::allowance_running(s, &self.state.allowance_use, t, boot_id))
            .map(|s| s.id.clone())
            .collect()
    }

    /// One row per schedule in an occurrence now that has an allowance (R34 status).
    fn allowance_views(&self, now: Option<Millis>) -> Vec<ipc::AllowanceView> {
        let Some(t) = now else {
            return Vec::new();
        };
        self.state
            .schedules
            .iter()
            .filter(|s| {
                !s.cancelled && schedule::current_occurrence_start(s, t, &self.boot_id).is_some()
            })
            .filter_map(|s| {
                let min = s.allowance_min?;
                let budget = schedule::allowance_budget_ms(min);
                let used =
                    schedule::current_allowance(s, &self.state.allowance_use, t, &self.boot_id)
                        .map(|u| schedule::allowance_used_at(u, t).min(budget))
                        .unwrap_or(0);
                Some(ipc::AllowanceView {
                    schedule_id: s.id.clone(),
                    budget_ms: budget,
                    used_ms: used,
                    running: schedule::allowance_running(
                        s,
                        &self.state.allowance_use,
                        t,
                        &self.boot_id,
                    ),
                })
            })
            .collect()
    }

    /// Close allowance pieces whose budget is used up, and drop rows whose schedule is gone
    /// or whose occurrence has ended. Saves when anything changed. Needs trusted time.
    fn allowance_housekeeping(&mut self, now: Option<Millis>, boot_id: &str) {
        let Some(t) = now else {
            return;
        };
        if self.state.allowance_use.is_empty() {
            return;
        }
        let before = self.state.allowance_use.clone();
        let schedules = &self.state.schedules;
        self.state.allowance_use.retain(|u| {
            schedules.iter().any(|s| {
                s.id == u.schedule_id
                    && schedule::current_occurrence_start(s, t, boot_id) == Some(u.occurrence_start)
            })
        });
        for u in self.state.allowance_use.iter_mut() {
            let Some(rs) = u.running_since else {
                continue;
            };
            let budget = schedules
                .iter()
                .find(|s| s.id == u.schedule_id)
                .and_then(|s| s.allowance_min)
                .map(schedule::allowance_budget_ms)
                .unwrap_or(0);
            if rs > t || schedule::allowance_used_at(u, t) >= budget {
                u.used_ms = budget;
                u.running_since = None;
            }
        }
        if self.state.allowance_use != before && self.store.save(&self.state).is_err() {
            // A failed save keeps the in-memory change; the policy already enforces from
            // memory, and the next change or periodic save writes it.
        }
    }

    /// Drop schedules that ended over a day ago (R18 addendum), so the saved state and every
    /// status reply stay small. Needs trusted time; never while the state is tampered (R35).
    fn prune_ended(&mut self, now: Option<Millis>, boot_id: &str) {
        let Some(t) = now else {
            return;
        };
        if self.tampered {
            return;
        }
        let before = self.state.schedules.len();
        self.state
            .schedules
            .retain(|s| !schedule::prunable(s, t, boot_id));
        if self.state.schedules.len() == before {
            return;
        }
        self.state.generation += 1;
        if self.store.save(&self.state).is_err() {
            // A failed save keeps the in-memory change; the dropped schedules had ended, and
            // the next change or periodic save writes it.
        }
    }

    pub(crate) fn policy_input<'a>(
        &'a self,
        now: Option<Millis>,
        boot_id: &'a str,
    ) -> PolicyInput<'a> {
        PolicyInput {
            state: &self.state,
            now,
            boot_id,
            os: self.platform.os(),
            install_dir: &self.install_dir,
            windows_dir: &self.windows_dir,
            chrome_hashes: &self.chrome_hashes,
            host_hashes: &self.host_hashes,
        }
    }

    /// R47 and the T19 addendum: with the scope set, only processes under the fixture folder are
    /// acted on, and those get session 1, so session-0 fixture processes are enforced.
    #[cfg(feature = "dev-escape")]
    fn apply_scope(&self, procs: &mut Vec<ProcessInfo>) {
        let Some(scope) = self.scope.as_deref() else {
            return;
        };
        procs.retain(|p| p.path.starts_with(scope));
        for p in procs.iter_mut() {
            p.session = 1;
        }
    }

    #[cfg(not(feature = "dev-escape"))]
    fn apply_scope(&self, _procs: &mut Vec<ProcessInfo>) {}

    /// R3: windowed, non-exempt processes of a user session, newest first (the snapshot order is
    /// newest first), unique by path, at most 50. Apps seen earlier that are closed now stay at
    /// the back until the list is full.
    fn update_recent(&mut self, procs: &[ProcessInfo], os: Os) {
        let mut recent: Vec<AppEntry> = Vec::new();
        for p in procs {
            if !p.has_window
                || p.session == 0
                || is_system_exempt_in(p, os, &self.install_dir, &self.windows_dir)
            {
                continue;
            }
            if recent.iter().any(|e| e.path == p.path) {
                continue;
            }
            if recent.len() >= MAX_RECENT {
                break;
            }
            recent.push(AppEntry {
                path: p.path.clone(),
                name: p.name.clone(),
                original_filename: p.original_filename.clone(),
                product_name: p.product_name.clone(),
                sha256: p.sha256.clone(),
                size: None,
                signer: None,
            });
        }
        let old = std::mem::take(&mut self.state.recent);
        for entry in old {
            if recent.len() >= MAX_RECENT {
                break;
            }
            if recent.iter().any(|e| e.path == entry.path) {
                continue;
            }
            recent.push(entry);
        }
        self.state.recent = recent;
    }

    /// Part 2 (Micromanager parity): the apps closed or minimized now, newest first, at most
    /// [`MAX_RECENT_BLOCKED`], one row per pid. In memory only: the saved state never holds
    /// them. One `AppBlocked` for the journal, at the pid's first close. A new pid of an app
    /// file that got its `AppBlocked` less than [`BLOCKED_EVENT_EVERY_MS`] ago (a helper that
    /// relaunches) gets no new row and no new event; it is still closed (service finding 7).
    fn record_blocked(
        &mut self,
        actions: &[Action],
        procs: &[ProcessInfo],
        now: Option<Millis>,
        mono: i64,
        events: &mut Vec<Event>,
    ) {
        let at = now.unwrap_or(0);
        self.last_blocked_event
            .retain(|_, last| mono - *last < BLOCKED_EVENT_EVERY_MS);
        // One tick can touch a pid once (the plan names each blocked process once); the
        // dedup keeps a repeated pid in the same tick from moving its own row twice.
        let mut acted: Vec<u32> = Vec::new();
        for action in actions {
            let pid = match action {
                Action::Minimize(pid) | Action::Kill(pid) => *pid,
            };
            if !acted.contains(&pid) {
                acted.push(pid);
            }
        }
        for pid in acted {
            let Some(p) = procs.iter().find(|p| p.pid == pid) else {
                continue;
            };
            let row = ipc::BlockedApp {
                name: p.name.clone(),
                path: p.path.clone(),
                at,
            };
            let known = self
                .recent_blocked
                .iter()
                .position(|(kept, _)| *kept == pid);
            match known {
                Some(index) => {
                    // The pid was closed before (its window reappeared, or the same pid
                    // re-enforced): the row refreshes and moves to the front, and the
                    // journal keeps its first line.
                    self.recent_blocked.remove(index);
                    self.recent_blocked.insert(0, (pid, row));
                }
                None => {
                    let file = if p.path.is_empty() {
                        p.name.clone()
                    } else {
                        p.path.clone()
                    };
                    if self.last_blocked_event.contains_key(&file) {
                        // The same app file was reported less than a minute ago.
                        continue;
                    }
                    self.last_blocked_event.insert(file, mono);
                    self.recent_blocked.insert(0, (pid, row));
                    if self.recent_blocked.len() > MAX_RECENT_BLOCKED {
                        self.recent_blocked.pop();
                    }
                    events.push(Event::AppBlocked {
                        name: p.name.clone(),
                        path: p.path.clone(),
                    });
                }
            }
        }
    }

    /// Schedule ids whose block is running now: an occurrence that has not ended. With no trusted
    /// time the same fail-closed answer the policy enforces with (R26, R27); a running break does
    /// not end the occurrence (R9).
    fn active_ids(&self, now: Option<Millis>, boot_id: &str) -> BTreeSet<String> {
        self.state
            .schedules
            .iter()
            .filter(|s| block_active(s, now, boot_id, self.state.last_trusted))
            .map(|s| s.id.clone())
            .collect()
    }

    /// Schedule ids in a break right now. Unknown with no trusted time: no break events then.
    fn break_ids(&self, now: Option<Millis>) -> BTreeSet<String> {
        match now {
            Some(t) => self
                .state
                .schedules
                .iter()
                .filter(|s| !s.cancelled && schedule::in_break(s, t))
                .map(|s| s.id.clone())
                .collect(),
            None => BTreeSet::new(),
        }
    }

    /// RTF8 (RT4L-01): the file sizes the arg-file hashing may match: for every block
    /// entry with a SHA-256 in a list that enforces now, its size when known — a named
    /// file is hashed only when its size equals one of these, since equal hashes need
    /// equal sizes (a padded copy of a blocked script is hashed the same way). An
    /// entry with a SHA but no size sets the `hash_any` flag instead: then every named
    /// file of at most 32 MiB is hashed as before.
    fn arg_hash_sizes(&self, now: Option<Millis>, boot_id: &str) -> (Vec<u64>, bool) {
        let input = self.policy_input(now, boot_id);
        let mut sizes: Vec<u64> = Vec::new();
        let mut hash_any = false;
        for list in enforcing_lists(&input) {
            if list.kind != ListKind::Block {
                continue;
            }
            for entry in &list.apps {
                if entry.sha256.is_none() {
                    continue;
                }
                // Only the size recorded when the entry was added counts: the file on
                // disk may have changed since, while a copy keeps the old bytes. With
                // no recorded size, `hash_any` hashes everything as before.
                match entry.size {
                    Some(size) => sizes.push(size),
                    None => hash_any = true,
                }
            }
        }
        (sizes, hash_any)
    }

    /// R38: true when the process snapshot may wait for the 5 s idle cadence: no schedule is
    /// enforcing or in a break now (an occurrence covers both), and none starts within the
    /// lookahead. With trusted time unknown the answer is fail closed (R26, R27): idle only
    /// when every schedule has provably ended, the same test the policy enforces with.
    fn idle_now(&self, now: Option<Millis>) -> bool {
        match now {
            Some(t) => self.state.schedules.iter().all(|s| {
                !block_active(s, Some(t), &self.boot_id, None)
                    && !starts_within(s, t, &self.boot_id)
            }),
            None => self
                .state
                .schedules
                .iter()
                .all(|s| !block_active(s, None, &self.boot_id, self.state.last_trusted)),
        }
    }

    /// About once a minute of monotonic time, save `last_trusted` — only ever upward (R27),
    /// and offline the lower bound (R26, R27 addendum).
    fn periodic_save(&mut self, mono: i64, now: Option<Millis>) {
        if mono - self.last_saved_trusted < SAVE_PERIOD_MS {
            return;
        }
        self.last_saved_trusted = mono;
        self.save_time(now);
    }
}

/// One service tick with the process snapshot taken OUTSIDE the engine lock (fix 7, 21 Nov
/// 2026). A full Windows snapshot can take seconds on a busy machine; while the tick held the
/// lock through it, every pipe request waited and the window froze. Now the lock is held
/// only to ask what the snapshot needs, and again to decide and act. `snapper` is a platform
/// owned by the tick thread, used only for snapshots; the engine's own platform still kills
/// and minimizes.
pub fn tick_unlocked<P: Platform, S: Platform>(
    engine: &std::sync::Mutex<Engine<P>>,
    snapper: &mut S,
) -> Vec<Event> {
    let lock = || {
        engine
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let request = lock().snapshot_request();
    let procs = request.map(|req| {
        snapper.set_arg_files(req.arg_files, &req.hash_sizes, req.hash_any);
        snapper.snapshot()
    });
    lock().tick_with(procs)
}

/// True when the block is running (an occurrence that has not ended, break minutes included).
/// With no trusted time (R26, R27) the block stays on unless it is provably over, like the
/// policy's `now_unknown_enforcing`: an until-restart block from another boot, or a timed block
/// that ended by `bound` (the saved lower bound of the real time, R26, R27 addendum).
fn block_active(s: &Schedule, now: Option<Millis>, boot_id: &str, bound: Option<Millis>) -> bool {
    if s.cancelled {
        return false;
    }
    match now {
        Some(t) => schedule::is_in_occurrence(s, t, boot_id),
        None => {
            !s.test_mode
                && !time::ended_by(s, bound, boot_id)
                && match &s.end {
                    EndRule::At { .. } => true,
                    EndRule::UntilRestart { boot_id: saved } => saved == boot_id,
                }
        }
    }
}

/// R38: true when `s` has an occurrence that starts strictly after `now` and within the start
/// lookahead (trusted time known, so a schedule that is running now was ruled out already). The
/// occurrence starts come from `schedule::occurrences` (R7, R16). A cancelled schedule never
/// starts; an `UntilRestart` schedule starts only on the boot it was saved for (R8).
fn starts_within(s: &Schedule, now: Millis, boot_id: &str) -> bool {
    if s.cancelled {
        return false;
    }
    let horizon = now.saturating_add(START_LOOKAHEAD_MS);
    match &s.end {
        EndRule::UntilRestart { boot_id: saved } => {
            *saved == boot_id && s.start > now && s.start <= horizon
        }
        EndRule::At { .. } => schedule::occurrences(s, now, horizon)
            .iter()
            .any(|&(start, _)| start > now),
    }
}

/// R47: the dev-only fixture folders for a scoped debug build.
#[cfg(feature = "dev-escape")]
pub const DEV_SCOPE_WIN: &str = r"C:\exile-test\fixtures\";
#[cfg(feature = "dev-escape")]
pub const DEV_SCOPE_LINUX: &str = "/var/lib/exile-test/fixtures/";

/// The env var carrying the dev scope. The name appears only here: release builds never compile
/// this function.
#[cfg(feature = "dev-escape")]
pub const DEV_SCOPE_ENV: &str = "EXILE_DEV_ESCAPE";

#[cfg(feature = "dev-escape")]
fn dev_scope_from_env() -> Option<String> {
    let raw = std::env::var(DEV_SCOPE_ENV).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// The shared test fixtures: a fake platform, process and schedule makers, store helpers.
#[cfg(test)]
pub(crate) mod testutil {
    use super::{Anchor, Engine, Millis};
    use crate::platform::api::Platform;
    use crate::store::{LoadResult, Store};
    use exile_core::model::{
        AppEntry, AppList, Breaks, EndRule, ListKind, Os, ProcessInfo, Schedule, State,
    };

    pub(crate) const T0: Millis = 1_700_000_000_000;
    pub(crate) const MIN: Millis = 60_000;
    pub(crate) const DAY: Millis = 86_400_000;
    pub(crate) const BOOT1: &str = "boot-1";
    pub(crate) const BOOT2: &str = "boot-2";
    pub(crate) const INSTALL: &str = "/usr/libexec/exile";

    /// A settable platform: the process list, the monotonic reading, the boot id, a PC clock the
    /// engine must ignore, and logs of the minimize and kill calls. R38 tests also read the
    /// counters: how many snapshots ran, and how often the boot id was read.
    pub(crate) struct FakePlatform {
        pub os: Os,
        pub procs: Vec<ProcessInfo>,
        pub mono: i64,
        /// The awake clock (no sleep); tests move it apart from `mono` to model sleep.
        pub awake: i64,
        pub boot: String,
        /// Never read by the engine (R25); a test changes it to prove that.
        pub pc_clock: i64,
        pub chrome: Vec<String>,
        pub minimized: Vec<u32>,
        pub killed: Vec<u32>,
        /// What `kill` answers (fix 3): false plays a kill Windows refused.
        pub kill_ok: bool,
        /// R38: how many times `snapshot` ran.
        pub snapshots: usize,
        /// R38: how many times `boot_id` ran (a cell: the trait takes `&self`).
        pub boot_reads: std::cell::Cell<usize>,
    }

    impl FakePlatform {
        pub(crate) fn new(os: Os, boot: &str) -> FakePlatform {
            FakePlatform {
                os,
                procs: Vec::new(),
                mono: 10_000,
                awake: 10_000,
                boot: boot.to_string(),
                pc_clock: T0,
                chrome: Vec::new(),
                minimized: Vec::new(),
                killed: Vec::new(),
                kill_ok: true,
                snapshots: 0,
                boot_reads: std::cell::Cell::new(0),
            }
        }
    }

    impl Platform for FakePlatform {
        fn os(&self) -> Os {
            self.os
        }
        fn snapshot(&mut self) -> Vec<ProcessInfo> {
            self.snapshots += 1;
            self.procs.clone()
        }
        fn minimize(&mut self, pid: u32) -> bool {
            let has_window = self.procs.iter().any(|p| p.pid == pid && p.has_window);
            self.minimized.push(pid);
            has_window
        }
        fn kill(&mut self, pid: u32) -> bool {
            self.killed.push(pid);
            self.kill_ok
        }
        fn mono_ms(&self) -> i64 {
            self.mono
        }
        fn awake_ms(&self) -> i64 {
            self.awake
        }
        fn boot_id(&self) -> String {
            self.boot_reads.set(self.boot_reads.get() + 1);
            self.boot.clone()
        }
        fn chrome_hashes(&mut self) -> Vec<String> {
            self.chrome.clone()
        }
    }

    pub(crate) fn proc(pid: u32, path: &str) -> ProcessInfo {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        ProcessInfo {
            pid,
            ppid: 1,
            path: path.to_string(),
            name,
            original_filename: None,
            product_name: None,
            sha256: None,
            session: 1,
            has_window: true,
            file_user_writable: false,
            microsoft_signed: false,
            cmdline: Vec::new(),
            arg_files: Vec::new(),
            arg_overflow: false,
            signer: None,
        }
    }

    pub(crate) fn windowless(mut p: ProcessInfo) -> ProcessInfo {
        p.has_window = false;
        p
    }

    pub(crate) fn session0(mut p: ProcessInfo) -> ProcessInfo {
        p.session = 0;
        p
    }

    pub(crate) fn app(path: &str) -> AppEntry {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        AppEntry {
            path: path.to_string(),
            name,
            original_filename: None,
            product_name: None,
            sha256: None,
            size: None,
            signer: None,
        }
    }

    pub(crate) fn list(id: &str, kind: ListKind, paths: &[&str]) -> AppList {
        AppList {
            id: id.to_string(),
            name: id.to_string(),
            kind,
            apps: paths.iter().map(|p| app(p)).collect(),
        }
    }

    pub(crate) fn allow_list(id: &str, paths: &[&str]) -> AppList {
        list(id, ListKind::Allow, paths)
    }

    pub(crate) fn block_list(id: &str, paths: &[&str]) -> AppList {
        list(id, ListKind::Block, paths)
    }

    pub(crate) fn at_schedule(id: &str, list_id: &str, start: Millis, end: Millis) -> Schedule {
        Schedule {
            id: id.to_string(),
            list_id: list_id.to_string(),
            start,
            end: EndRule::At { end },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        }
    }

    pub(crate) fn at_breaks_schedule(
        id: &str,
        list_id: &str,
        start: Millis,
        end: Millis,
        work_min: u32,
        break_min: u32,
    ) -> Schedule {
        let mut s = at_schedule(id, list_id, start, end);
        s.breaks = Some(Breaks {
            work_min,
            break_min,
        });
        s
    }

    pub(crate) fn until_restart_schedule(
        id: &str,
        list_id: &str,
        start: Millis,
        boot_id: &str,
    ) -> Schedule {
        Schedule {
            id: id.to_string(),
            list_id: list_id.to_string(),
            start,
            end: EndRule::UntilRestart {
                boot_id: boot_id.to_string(),
            },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        }
    }

    /// A platform with the given process set, on Linux, for the given boot.
    pub(crate) fn linux_platform(boot: &str, procs: Vec<ProcessInfo>) -> FakePlatform {
        let mut fake = FakePlatform::new(Os::Linux, boot);
        fake.procs = procs;
        fake
    }

    /// Open the store in `dir` (the tests assert the `LoadResult` themselves).
    pub(crate) fn open_store(dir: &std::path::Path) -> (Store, LoadResult) {
        Store::open(dir).expect("open the store")
    }

    /// Write a state into a fresh store directory, as a previous run would have saved it.
    pub(crate) fn save_seed(dir: &std::path::Path, seed: impl FnOnce(&mut State)) {
        let (store, _) = Store::open(dir).expect("open a fresh store");
        let mut state = State::default();
        seed(&mut state);
        store.save(&state).expect("save the seeded state");
    }

    /// Set the anchor at the platform's current monotonic reading (fake time: call directly).
    pub(crate) fn anchor_now(e: &mut Engine<FakePlatform>, utc: Millis) {
        let anchor = Anchor {
            utc,
            mono: e.platform.mono,
            boot_id: e.platform.boot.clone(),
        };
        e.set_anchor(anchor);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::testutil::*;

    fn engine_with(
        dir: &std::path::Path,
        boot: &str,
        procs: Vec<ProcessInfo>,
    ) -> Engine<FakePlatform> {
        let (store, load) = open_store(dir);
        assert!(matches!(load, LoadResult::Loaded(_)));
        Engine::new(linux_platform(boot, procs), store, load, INSTALL)
    }

    /// R18 addendum: a schedule that ended over a day ago leaves the saved state; one that
    /// ended within the day, one still to come, and a running one stay.
    #[test]
    fn ended_schedules_leave_the_state_after_a_day() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let day = 24 * 60 * MIN;
        save_seed(&dir, |st| {
            st.lists.push(block_list("l1", &["/opt/games/game"]));
            st.schedules
                .push(at_schedule("old", "l1", T0 - 3 * day, T0 - 2 * day));
            st.schedules.push(at_schedule(
                "recent",
                "l1",
                T0 - 2 * MIN - 60 * MIN,
                T0 - 60 * MIN,
            ));
            let mut cancelled = at_schedule("cancelled", "l1", T0 - 2 * day, T0 + day);
            cancelled.cancelled = true;
            st.schedules.push(cancelled);
            st.schedules
                .push(until_restart_schedule("restart", "l1", T0 - 2 * day, BOOT2));
            st.schedules
                .push(at_schedule("running", "l1", T0 - MIN, T0 + 30 * MIN));
            st.schedules
                .push(at_schedule("later", "l1", T0 + day, T0 + day + 30 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(3, "/opt/games/game")]);
        anchor_now(&mut e, T0);

        e.tick();

        let ids: Vec<&str> = e.state.schedules.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["recent", "running", "later"]);
        assert_eq!(
            e.platform.killed,
            vec![3],
            "the running block still enforces"
        );
        let (_, load) = open_store(&dir);
        let LoadResult::Loaded(saved) = load else {
            panic!("the store reloads");
        };
        let saved: Vec<String> = saved.schedules.iter().map(|s| s.id.clone()).collect();
        assert_eq!(
            saved,
            vec!["recent", "running", "later"],
            "the drop is saved"
        );
    }

    /// R37: an allowlist block keeps killing a non-listed app with no client ever connected.
    #[test]
    fn r37_enforce_without_ui() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 30 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(3, "/opt/games/game")]);
        anchor_now(&mut e, T0);

        let events = e.tick();

        assert_eq!(e.platform.killed, vec![3]);
        assert!(e.platform.minimized.is_empty());
        assert!(e.status().locked);
        assert!(events.contains(&Event::BlockStarted {
            id: "s1".to_string()
        }));
    }

    /// Exile's install folder in the Windows window-report tests.
    const WIN_INSTALL: &str = r"C:\Program Files\Exile";

    /// The real desktop app in `session`, as the Windows pipe reads it from the OS.
    fn ui_caller(session: u32) -> Caller {
        Caller {
            path: Some(format!(r"{WIN_INSTALL}\exile.exe")),
            session: Some(session),
        }
    }

    /// An allow-list block over `procs` on Windows with window reports on, anchored at T0.
    fn windows_report_engine(
        dir: &std::path::Path,
        procs: Vec<ProcessInfo>,
    ) -> Engine<FakePlatform> {
        save_seed(dir, |st| {
            st.lists
                .push(allow_list("l1", &[r"C:\Users\u\AppData\Local\ide\ide.exe"]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 30 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut plat = FakePlatform::new(Os::Windows, BOOT1);
        plat.procs = procs;
        let (store, load) = open_store(dir);
        let mut e = Engine::new(plat, store, load, WIN_INSTALL);
        e.use_window_reports();
        anchor_now(&mut e, T0);
        e
    }

    /// Move the fake clocks on in steps below the wake-jump limit, ticking each step.
    fn pass_ms(e: &mut Engine<FakePlatform>, ms: i64) {
        let mut left = ms;
        while left > 0 {
            let step = left.min(10_000);
            e.platform.mono += step;
            e.platform.awake += step;
            e.tick();
            left -= step;
        }
    }

    /// A report from the real desktop app in session 1; the answer is the pids to minimize.
    fn report(e: &mut Engine<FakePlatform>, pids: Vec<u32>, failed: Vec<u32>) -> Vec<u32> {
        e.report_windows(pids, failed, &ui_caller(1))
            .expect("the app's report is taken")
    }

    fn sorted_kills(e: &Engine<FakePlatform>) -> Vec<u32> {
        let mut killed = e.platform.killed.clone();
        killed.sort_unstable();
        killed.dedup();
        killed
    }

    /// The Windows service runs in session 0 and sees no user windows, so `has_window` comes
    /// from the desktop's reports (21 Nov 2026: Notion stayed open under an allow list). With
    /// no fresh report every process counts as an app (after the start grace, R45 addendum
    /// 22 Nov 2026); a fresh report names the windowed pids.
    #[test]
    fn window_reports_decide_the_background_rule() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let mut e = windows_report_engine(
            tmp.path(),
            vec![
                windowless(proc(
                    7,
                    r"C:\Program Files\WindowsApps\Notion_7.4_x64__abc\Notion\Notion.exe",
                )),
                windowless(proc(8, r"C:\Program Files\Common Files\Vendor\helper.exe")),
            ],
        );
        assert_eq!(e.window_health(), (true, None));

        // No report yet, after the start grace: fail closed, both close.
        pass_ms(&mut e, START_GRACE_MS);
        e.platform.killed.clear();
        e.tick();
        assert_eq!(sorted_kills(&e), vec![7, 8]);

        // A fresh report: Notion shows a window and closes; the windowless helper stays.
        e.platform.killed.clear();
        e.report_windows(vec![7], Vec::new(), &ui_caller(1))
            .expect("the app's report is taken");
        assert_eq!(e.window_health(), (true, Some(0)));
        e.tick();
        assert_eq!(e.platform.killed, vec![7]);

        // A stale report counts for nothing: both close again.
        e.platform.killed.clear();
        e.platform.mono += WINDOW_REPORT_MAX_AGE_MS + 1;
        e.platform.awake += WINDOW_REPORT_MAX_AGE_MS + 1;
        e.tick();
        assert_eq!(sorted_kills(&e), vec![7, 8]);
    }

    /// 9 Dec 2026, the owner's laptop: at the first tick after each wake the allow list closed
    /// the touchpad, audio and graphics helpers (ETDCtrl, SECOCL64, NVDisplay.Container,
    /// atieclxx). The report age counted the sleep (`GetTickCount64`), so the last report
    /// before the sleep looked stale and every process counted as windowed until the desktop
    /// part reported again. The age now counts awake time only; a stopped desktop part still
    /// fails closed after the normal 5 s of awake time.
    #[test]
    fn window_report_age_does_not_count_sleep() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let mut e = windows_report_engine(
            tmp.path(),
            vec![
                windowless(proc(
                    7,
                    r"C:\Program Files\WindowsApps\Notion_7.4_x64__abc\Notion\Notion.exe",
                )),
                windowless(proc(8, r"C:\Windows\System32\SECOCL64.exe")),
            ],
        );
        report(&mut e, vec![7], Vec::new());
        e.tick();
        assert_eq!(e.platform.killed, vec![7]);

        // 20 minutes of sleep: the monotonic clock moves, the awake clock does not. The
        // report from just before the sleep still counts, so the helper stays open.
        e.platform.killed.clear();
        e.platform.mono += 20 * MIN;
        e.tick();
        assert_eq!(
            e.platform.killed,
            vec![7],
            "the helper stays open after a wake"
        );

        // The desktop part does not report again: 5 s of awake time later both close.
        e.platform.killed.clear();
        e.platform.mono += WINDOW_REPORT_MAX_AGE_MS + 1;
        e.platform.awake += WINDOW_REPORT_MAX_AGE_MS + 1;
        e.tick();
        assert_eq!(
            sorted_kills(&e),
            vec![7, 8],
            "a stopped reporter still fails closed"
        );
    }

    /// R45 addendum (22 Nov 2026), lock.txt finding 1: only `exile.exe` in the install
    /// folder, in a user session, may report windows. A report from any other program (an
    /// empty one claims every app is windowless) is refused and frees nothing.
    #[test]
    fn window_reports_only_from_the_desktop_app() {
        let tmp = tempfile::tempdir().expect("temp dir");
        // A windowed game in Program Files and a windowless protected helper.
        let mut e = windows_report_engine(
            tmp.path(),
            vec![
                proc(
                    7,
                    r"C:\Program Files (x86)\Steam\steamapps\common\Game\game.exe",
                ),
                windowless(proc(8, r"C:\Program Files\Common Files\Vendor\helper.exe")),
            ],
        );
        pass_ms(&mut e, START_GRACE_MS);

        let liars = [
            Caller::default(),
            Caller {
                path: Some(r"C:\Users\u\Downloads\exile.exe".to_string()),
                session: Some(1),
            },
            Caller {
                path: Some(r"C:\Program Files\Exile-Evil\exile.exe".to_string()),
                session: Some(1),
            },
            Caller {
                path: Some(format!(r"{WIN_INSTALL}\exiled.exe")),
                session: Some(1),
            },
            Caller {
                path: None,
                session: Some(1),
            },
        ];
        for liar in &liars {
            assert_eq!(
                e.report_windows(vec![8], Vec::new(), liar),
                Err(ReportRefused::NotTheApp),
                "{liar:?}"
            );
        }
        // The right file, but no user session: refused too.
        for session in [None, Some(0), Some(SESSION_UNKNOWN)] {
            let caller = Caller {
                path: ui_caller(1).path,
                session,
            };
            assert_eq!(
                e.report_windows(vec![8], Vec::new(), &caller),
                Err(ReportRefused::NoSession)
            );
        }
        assert_eq!(e.window_health(), (true, None), "no refused report is kept");
        // Nothing was freed: both still count as apps and close.
        e.platform.killed.clear();
        e.tick();
        assert_eq!(sorted_kills(&e), vec![7, 8]);

        // The pipe path: a refused report is an error answer.
        let resp = crate::server::handle(
            &mut e,
            ipc::Request::ReportWindows {
                pids: vec![8],
                minimize_failed: Vec::new(),
            },
        );
        assert!(matches!(resp, ipc::Response::Error { .. }), "{resp:?}");

        // The real app, spelled in another case and with forward slashes, is taken: the game
        // is in the report, so it is an app and closes; the helper is not, so it stays.
        let real = Caller {
            path: Some(r"c:/program files/exile/EXILE.EXE".to_string()),
            session: Some(1),
        };
        assert_eq!(e.report_windows(vec![7], Vec::new(), &real), Ok(Vec::new()));
        e.platform.killed.clear();
        e.tick();
        assert_eq!(e.platform.killed, vec![7]);
    }

    /// R45 addendum (22 Nov 2026): a report counts only for its own session, and an empty
    /// report is ignored (a real desktop always shows the taskbar), so it cannot mark every
    /// process windowless.
    #[test]
    fn window_reports_are_per_session_and_empty_ones_are_ignored() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let helper = r"C:\Program Files\Common Files\Vendor\helper.exe";
        // Its own folder: a blocked process would tie a helper in its folder to it (R30).
        let mut other = windowless(proc(9, r"C:\Program Files\Other Vendor\agent.exe"));
        other.session = 2;
        let mut e = windows_report_engine(
            tmp.path(),
            vec![
                proc(
                    7,
                    r"C:\Program Files (x86)\Steam\steamapps\common\Game\game.exe",
                ),
                windowless(proc(8, helper)),
                other,
            ],
        );
        pass_ms(&mut e, START_GRACE_MS);

        // Session 1 reports its explorer only: its helper (8) stays, its game (7) is not in
        // the report so it counts windowless and stays too, but session 2 has no report of
        // its own, so its helper (9) counts as an app and closes.
        e.report_windows(vec![100], Vec::new(), &ui_caller(1))
            .expect("taken");
        e.platform.killed.clear();
        e.tick();
        assert_eq!(e.platform.killed, vec![9]);

        // An empty report is taken without error but changes nothing; once the last real
        // report is stale, session 1 fails closed although empty reports keep coming.
        e.platform.mono += WINDOW_REPORT_MAX_AGE_MS + 1;
        e.platform.awake += WINDOW_REPORT_MAX_AGE_MS + 1;
        assert_eq!(
            e.report_windows(Vec::new(), Vec::new(), &ui_caller(1)),
            Ok(Vec::new())
        );
        e.platform.killed.clear();
        e.tick();
        assert_eq!(sorted_kills(&e), vec![7, 8, 9]);
    }

    /// R45 addendum (22 Nov 2026), service.txt finding 4 / policy.txt finding 1: in the first
    /// 30 s after the service starts, before the desktop app's first report, a windowless
    /// process in a protected folder is not closed. A process anywhere else still closes,
    /// and once the grace is over without a report, everything fails closed again. The first
    /// report of a session ends that session's grace.
    #[test]
    fn start_grace_keeps_protected_helpers_until_the_first_report() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let mut e = windows_report_engine(
            tmp.path(),
            vec![
                windowless(proc(
                    7,
                    r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe",
                )),
                windowless(proc(
                    8,
                    r"C:\Program Files\Common Files\Vendor\SECOCL64.exe",
                )),
                proc(9, r"C:\Users\u\AppData\Local\game\game.exe"),
                proc(10, r"D:\Games\game.exe"),
            ],
        );
        // In the grace: only the apps outside the protected folders close.
        e.tick();
        assert_eq!(sorted_kills(&e), vec![9, 10]);
        e.platform.killed.clear();
        pass_ms(&mut e, START_GRACE_MS - 10_000);
        assert_eq!(sorted_kills(&e), vec![9, 10], "still in the grace");

        // The grace ends: no report came, so every process counts as an app.
        e.platform.killed.clear();
        pass_ms(&mut e, 10_000);
        assert_eq!(sorted_kills(&e), vec![7, 8, 9, 10]);
    }

    /// R45 addendum (22 Nov 2026): the first accepted report ends the grace for its session;
    /// a stale report after that fails closed even while the 30 s are not over.
    #[test]
    fn first_report_ends_the_start_grace() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let mut e = windows_report_engine(
            tmp.path(),
            vec![windowless(proc(
                8,
                r"C:\Program Files\Common Files\Vendor\SECOCL64.exe",
            ))],
        );
        e.report_windows(vec![100], Vec::new(), &ui_caller(1))
            .expect("taken");
        e.tick();
        assert!(e.platform.killed.is_empty());
        e.platform.mono += WINDOW_REPORT_MAX_AGE_MS + 1;
        e.platform.awake += WINDOW_REPORT_MAX_AGE_MS + 1;
        e.tick();
        assert_eq!(e.platform.killed, vec![8]);
    }

    /// R12: with the Minimize setting a windowed app is minimized; a windowless app is closed.
    #[test]
    fn r12_minimize_or_close() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 30 * MIN));
            st.settings.action = BlockAction::Minimize;
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(
            &dir,
            BOOT1,
            vec![
                proc(1, "/opt/games/game"),
                windowless(proc(2, "/opt/games/ghost")),
            ],
        );
        anchor_now(&mut e, T0);

        e.tick();

        assert_eq!(e.platform.minimized, vec![1]);
        assert_eq!(e.platform.killed, vec![2]);
    }

    /// R12 addendum (22 Nov 2026, service finding 1): the Windows service runs in session 0
    /// and cannot minimize the user's windows (EnumWindows there sees none), so the minimize
    /// goes to the desktop part in the answer to its window report. The app is closed only
    /// when nobody can minimize it: no fresh report, the desktop part found no window, or
    /// the desktop part did not pick the minimize up in time.
    #[test]
    fn r12_minimize_goes_through_the_desktop_part_on_windows() {
        let game = r"C:\Games\game.exe";
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(block_list("l1", &[game]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 30 * MIN));
            st.settings.action = BlockAction::Minimize;
            st.last_trusted = Some(T0);
        });
        let mut plat = FakePlatform::new(Os::Windows, BOOT1);
        plat.procs = vec![proc(7, game)];
        let (store, load) = open_store(&dir);
        let mut e = Engine::new(plat, store, load, WIN_INSTALL);
        e.use_window_reports();
        anchor_now(&mut e, T0);

        // No report: no desktop part runs to minimize, so the app closes (fail closed).
        e.tick();
        assert_eq!(e.platform.killed, vec![7]);
        e.platform.killed.clear();

        // A fresh report shows its window: the tick asks the desktop part, the session-0
        // platform minimize is never used, and nothing is killed.
        assert!(report(&mut e, vec![7], Vec::new()).is_empty());
        e.tick();
        assert!(e.platform.killed.is_empty());
        assert!(e.platform.minimized.is_empty());
        assert_eq!(report(&mut e, vec![7], Vec::new()), vec![7]);
        // Taken once: the next report has nothing new until the next tick asks again.
        assert!(report(&mut e, vec![7], Vec::new()).is_empty());
        e.platform.mono += 1_000;
        e.platform.awake += 1_000;
        report(&mut e, vec![7], Vec::new());
        e.tick();
        assert!(e.platform.killed.is_empty());
        assert_eq!(report(&mut e, vec![7], Vec::new()), vec![7]);

        // The desktop part found no window for it: the next tick closes it.
        report(&mut e, vec![7], vec![7]);
        e.tick();
        assert_eq!(e.platform.killed, vec![7]);
        assert!(report(&mut e, vec![7], Vec::new()).is_empty());
        e.platform.killed.clear();

        // A new process (new pid) that nobody picks up within the handoff time closes, while
        // the report itself is still fresh.
        e.platform.procs = vec![proc(8, game)];
        e.platform.mono += 1_000;
        e.platform.awake += 1_000;
        report(&mut e, vec![8], Vec::new());
        e.tick();
        assert!(e.platform.killed.is_empty());
        e.platform.mono += MINIMIZE_HANDOFF_MS + 1;
        e.platform.awake += MINIMIZE_HANDOFF_MS + 1;
        e.tick();
        assert_eq!(e.platform.killed, vec![8]);
        e.platform.killed.clear();

        // An app that is gone is never minimized late.
        e.platform.mono += 1_000;
        e.platform.awake += 1_000;
        report(&mut e, vec![8], Vec::new());
        e.tick();
        e.platform.procs.clear();
        e.tick();
        assert!(report(&mut e, Vec::new(), Vec::new()).is_empty());

        // A stale report closes again, even with a window in it.
        e.platform.procs = vec![proc(9, game)];
        report(&mut e, vec![9], Vec::new());
        e.platform.mono += WINDOW_REPORT_MAX_AGE_MS + 1;
        e.platform.awake += WINDOW_REPORT_MAX_AGE_MS + 1;
        e.tick();
        assert_eq!(e.platform.killed, vec![9]);
        assert!(e.platform.minimized.is_empty());
    }

    /// R12 addendum (22 Nov 2026, new-app grace): live on the laptop, an app opened during a
    /// Minimize block was closed in the same second, because its window was not in the
    /// desktop part's report yet. A new blocked process without a window now waits up to
    /// [`NEW_APP_WINDOW_GRACE_MS`]: it is minimized once a report shows its window, and
    /// closed when it still has none after the grace. The Close setting closes at once.
    #[test]
    fn r12_new_app_waits_for_its_window_before_close() {
        let game = r"C:\Games\game.exe";
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(block_list("l1", &[game]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 30 * MIN));
            st.settings.action = BlockAction::Minimize;
            st.last_trusted = Some(T0);
        });
        let mut plat = FakePlatform::new(Os::Windows, BOOT1);
        plat.procs = vec![proc(7, game)];
        let (store, load) = open_store(&dir);
        let mut e = Engine::new(plat, store, load, WIN_INSTALL);
        e.use_window_reports();
        anchor_now(&mut e, T0);
        // The desktop part runs (a fresh report), but the app's window is not in it yet.
        let other = 100;
        report(&mut e, vec![other], Vec::new());

        // Just started, no window yet: not closed this tick, and not handed over either.
        e.tick();
        assert!(
            e.platform.killed.is_empty(),
            "a new app must not close at once"
        );
        assert!(report(&mut e, vec![other], Vec::new()).is_empty());

        // Its window shows in the next report: the tick hands the minimize to the desktop part.
        e.platform.mono += 1_000;
        e.platform.awake += 1_000;
        report(&mut e, vec![other, 7], Vec::new());
        e.tick();
        assert!(e.platform.killed.is_empty());
        assert_eq!(report(&mut e, vec![other, 7], Vec::new()), vec![7]);

        // A new process that never shows a window closes after the grace (fail closed); the
        // windowed one is never closed.
        e.platform.procs.push(proc(8, game));
        e.platform.mono += 1_000;
        e.platform.awake += 1_000;
        report(&mut e, vec![other, 7], Vec::new());
        e.tick();
        let seen_8 = e.platform.mono;
        assert!(e.platform.killed.is_empty());
        while e.platform.mono - seen_8 < NEW_APP_WINDOW_GRACE_MS {
            assert!(e.platform.killed.is_empty(), "closed inside the grace");
            e.platform.mono += 1_000;
            e.platform.awake += 1_000;
            report(&mut e, vec![other, 7], Vec::new());
            e.tick();
        }
        assert_eq!(e.platform.killed, vec![8]);
        e.platform.killed.clear();

        // The Close setting is unchanged: a new windowless app closes at once.
        e.state.settings.action = BlockAction::Close;
        e.platform.procs = vec![proc(9, game)];
        e.platform.mono += 1_000;
        e.platform.awake += 1_000;
        report(&mut e, vec![other], Vec::new());
        e.tick();
        assert_eq!(e.platform.killed, vec![9]);
    }

    /// R24: between checks the trusted time moves with the monotonic clock, never the PC clock.
    #[test]
    fn r24_monotonic_between_checks() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let (store, load) = open_store(tmp.path());
        assert!(matches!(load, LoadResult::Fresh));
        let mut e = Engine::new(linux_platform(BOOT1, Vec::new()), store, load, INSTALL);
        e.set_anchor(Anchor {
            utc: T0,
            mono: 1_000,
            boot_id: BOOT1.to_string(),
        });

        e.platform.mono = 1_000 + 600_000;

        assert_eq!(e.trusted_now(), Some(T0 + 600_000));
        // Exactly 10 minutes is not yet "> 10 minutes".
        assert!(!e.needs_time());
        // One millisecond more, and the refresh is due.
        e.platform.mono += 1;
        assert!(e.needs_time());
    }

    /// R25: a change of the PC clock changes nothing in tick or status.
    #[test]
    fn r25_clock_change_ignored() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 30 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(5, "/opt/games/game")]);
        anchor_now(&mut e, T0);
        assert_eq!(
            e.tick(),
            vec![
                Event::AppBlocked {
                    name: "game".to_string(),
                    path: "/opt/games/game".to_string()
                },
                Event::BlockStarted {
                    id: "s1".to_string()
                }
            ]
        );
        assert_eq!(e.status().trusted_now, Some(T0));

        // +1 year on the PC clock; monotonic time moves one normal minute.
        e.platform.pc_clock += 365 * DAY;
        e.platform.mono += MIN;
        e.tick();

        assert_eq!(e.status().trusted_now, Some(T0 + MIN));
        assert_eq!(e.platform.killed, vec![5, 5]);
    }

    /// R26: with no trusted time a long-past timer block still enforces, and the saved
    /// `last_trusted` keeps the trusted time from going back.
    #[test]
    fn r26_offline_does_not_end_early() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            // Started yesterday, ends tomorrow: past its end by the PC clock below, but not
            // by the last trusted instant (a block that ended before that instant is provably
            // over, R26 and R27 addendum of 21 Nov 2026).
            st.schedules
                .push(at_schedule("s1", "l1", T0 - DAY, T0 + DAY));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(7, "/opt/games/game")]);
        // The PC clock claims a time long past the end; the engine does not read it.
        e.platform.pc_clock = T0 + 10 * DAY;

        e.tick();
        assert_eq!(e.platform.killed, vec![7]);
        let status = e.status();
        assert!(status.locked);
        assert!(!status.time_ok);

        // An anchor that claims an earlier instant cannot move trusted time back (R27 floor).
        e.set_anchor(Anchor {
            utc: T0 - 3_600_000,
            mono: e.platform.mono,
            boot_id: BOOT1.to_string(),
        });
        assert_eq!(e.trusted_now(), Some(T0));
    }

    /// R27: a block outlives a reboot; the end depends on trusted time only.
    #[test]
    fn r27_survive_reboot() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_schedule("s30", "l1", T0, T0 + 30 * MIN));
        });
        let mut plat = linux_platform(BOOT1, vec![proc(7, "/opt/games/game")]);
        plat.mono = 1_000;
        let (store, load) = open_store(&dir);
        let mut a = Engine::new(plat, store, load, INSTALL);
        a.set_anchor(Anchor {
            utc: T0,
            mono: 1_000,
            boot_id: BOOT1.to_string(),
        });
        a.tick();
        assert_eq!(a.platform.killed, vec![7]);

        // Reboot: a new boot id, the monotonic clock near zero, no anchor yet.
        let mut plat = linux_platform(BOOT2, vec![proc(7, "/opt/games/game")]);
        plat.mono = 500;
        let (store, load) = open_store(&dir);
        assert!(matches!(load, LoadResult::Loaded(_)));
        let mut b = Engine::new(plat, store, load, INSTALL);
        let status = b.status();
        assert!(status.locked);
        assert!(status.enforcing_ids.contains(&"s30".to_string()));
        assert!(!status.time_ok);
        b.tick();
        assert_eq!(b.platform.killed, vec![7]);

        // An anchor before the end: still enforcing.
        b.set_anchor(Anchor {
            utc: T0 + 10 * MIN,
            mono: 500,
            boot_id: BOOT2.to_string(),
        });
        assert!(b.status().enforcing_ids.contains(&"s30".to_string()));
        b.tick();
        assert_eq!(b.platform.killed, vec![7, 7]);

        // An anchor past the end: the block is over.
        b.set_anchor(Anchor {
            utc: T0 + 31 * MIN,
            mono: 500,
            boot_id: BOOT2.to_string(),
        });
        let status = b.status();
        assert!(!status.locked);
        assert!(status.enforcing_ids.is_empty());
        b.tick();
        assert_eq!(b.platform.killed, vec![7, 7]);

        // A 60 s monotonic jump between ticks asks for a time refresh.
        b.platform.mono += 60_000;
        assert!(b.needs_time());
    }

    /// The R26/R27 addendum fixture: a 25-minute block from T0, saved by a run that last had
    /// trusted time at T0 + 5 min, opened on a new boot with no trusted time.
    fn offline_reboot(dir: &std::path::Path) -> Engine<FakePlatform> {
        save_seed(dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_schedule("s25", "l1", T0, T0 + 25 * MIN));
            st.last_trusted = Some(T0 + 5 * MIN);
        });
        let mut e = engine_with(dir, BOOT2, vec![proc(7, "/opt/games/game")]);
        e.tick();
        assert_eq!(e.platform.killed, vec![7]);
        assert!(!e.status().time_ok);
        e
    }

    /// Move both clocks by `ms` of awake time (no sleep).
    fn awake_for(e: &mut Engine<FakePlatform>, ms: Millis) {
        e.platform.mono += ms;
        e.platform.awake += ms;
    }

    /// R26, R27 addendum: offline after a reboot, the saved instant plus this boot's awake time
    /// passes the end, so the block ends, and the bound is saved for the next boot.
    #[test]
    fn r27_offline_reboot_ends_by_awake_time() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let mut e = offline_reboot(tmp.path());

        awake_for(&mut e, 21 * MIN);
        let events = e.tick();

        assert_eq!(e.platform.killed, vec![7], "the game runs again");
        assert!(events.contains(&Event::BlockEnded {
            id: "s25".to_string()
        }));
        let status = e.status();
        assert!(status.enforcing_ids.is_empty());
        assert!(!status.time_ok, "the bound is not trusted time");
        let (_, load) = open_store(tmp.path());
        let LoadResult::Loaded(saved) = load else {
            panic!("the saved state loads");
        };
        assert!(saved.last_trusted.is_some_and(|t| t >= T0 + 25 * MIN));
    }

    /// R26, R27 addendum: offline after a reboot, before the end the block stays on; the awake
    /// time adds up over two offline boots, and the block ends only once the sum passes the end.
    #[test]
    fn r27_offline_reboot_before_end_stays_on() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let mut e = offline_reboot(tmp.path());
        awake_for(&mut e, 10 * MIN);
        e.tick();
        assert_eq!(e.platform.killed, vec![7, 7]);
        assert!(e.status().enforcing_ids.contains(&"s25".to_string()));
        drop(e);

        // A second offline reboot: about 15 min are proved; 9 more are not enough.
        let mut e = engine_with(tmp.path(), "boot-3", vec![proc(7, "/opt/games/game")]);
        awake_for(&mut e, 9 * MIN);
        e.tick();
        assert_eq!(e.platform.killed, vec![7]);
        assert!(e.status().enforcing_ids.contains(&"s25".to_string()));
        awake_for(&mut e, 2 * MIN);
        e.tick();
        assert_eq!(e.platform.killed, vec![7]);
        assert!(e.status().enforcing_ids.is_empty());
    }

    /// R25 with the R26/R27 addendum: a PC clock change and sleep (the boot-time clock jumps,
    /// the awake clock does not) do not move the bound; only awake time does.
    #[test]
    fn r25_offline_bound_ignores_clock_and_sleep() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let mut e = offline_reboot(tmp.path());

        e.platform.pc_clock += 365 * DAY;
        e.platform.mono += 2 * DAY;
        e.platform.awake += MIN;
        e.tick();

        assert_eq!(e.platform.killed, vec![7, 7]);
        assert!(e.status().enforcing_ids.contains(&"s25".to_string()));
        let bound = e.state.last_trusted.expect("a bound");
        assert!(bound > T0 + 5 * MIN && bound <= T0 + 6 * MIN);
    }

    /// R35 with the R26/R27 addendum: a bad awake reading (the clock went back, or the call
    /// failed and gave 0) never moves the bound, so the block stays on.
    #[test]
    fn r35_bad_awake_reading_keeps_block_on() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let mut e = offline_reboot(tmp.path());
        let before = e.state.last_trusted;

        e.platform.awake = 0;
        e.platform.mono += 30 * MIN;
        e.tick();

        assert_eq!(e.platform.killed, vec![7, 7]);
        assert!(e.status().enforcing_ids.contains(&"s25".to_string()));
        assert_eq!(e.state.last_trusted, before);
    }

    /// R27 with the addendum: when trusted time returns it wins; the awake clock no longer
    /// moves the time, and the block ends by the trusted end only.
    #[test]
    fn r27_trusted_time_overrides_bound() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let mut e = offline_reboot(tmp.path());
        awake_for(&mut e, 10 * MIN);
        e.tick();
        assert!(e.state.last_trusted.is_some_and(|t| t < T0 + 15 * MIN));

        anchor_now(&mut e, T0 + 20 * MIN);
        assert_eq!(e.trusted_now(), Some(T0 + 20 * MIN));
        // Awake time alone (no monotonic time) does not move trusted time past the end.
        e.platform.awake += 30 * MIN;
        e.tick();
        assert_eq!(e.trusted_now(), Some(T0 + 20 * MIN));
        assert_eq!(e.platform.killed, vec![7, 7, 7]);
        assert!(e.status().enforcing_ids.contains(&"s25".to_string()));

        anchor_now(&mut e, T0 + 26 * MIN);
        e.tick();
        assert_eq!(e.platform.killed, vec![7, 7, 7]);
        assert!(e.status().enforcing_ids.is_empty());
        assert_eq!(e.state.last_trusted, Some(T0 + 26 * MIN));
    }

    /// R8: an until-restart block from boot one does not enforce on boot two.
    #[test]
    fn r08_until_restart() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(until_restart_schedule("s8", "l1", T0, BOOT1));
        });
        let mut a = engine_with(&dir, BOOT1, vec![proc(9, "/opt/games/game")]);
        anchor_now(&mut a, T0);
        a.tick();
        assert_eq!(a.platform.killed, vec![9]);

        let mut b = engine_with(&dir, BOOT2, vec![proc(9, "/opt/games/game")]);
        assert!(!b.status().locked);
        b.tick();
        assert!(b.platform.killed.is_empty());
        assert!(b.status().enforcing_ids.is_empty());
    }

    /// R9: during the break minute nothing is enforced; after it enforcement resumes, with
    /// BreakStarted and BreakEnded events.
    #[test]
    fn r09_break_pauses_enforcement() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_breaks_schedule("s9", "l1", T0, T0 + 10 * MIN, 1, 1));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(11, "/opt/games/game")]);
        anchor_now(&mut e, T0);

        // First work minute: enforced.
        let events = e.tick();
        assert_eq!(e.platform.killed, vec![11]);
        assert!(events.contains(&Event::BlockStarted {
            id: "s9".to_string()
        }));

        // 90 s in: the break minute. Nothing is killed.
        e.platform.mono += 90_000;
        let events = e.tick();
        assert_eq!(e.platform.killed.len(), 1);
        assert!(e.status().in_break_ids.contains(&"s9".to_string()));
        assert!(events.contains(&Event::BreakStarted {
            id: "s9".to_string()
        }));

        // 150 s in: work again. Killed, and the break has ended.
        e.platform.mono += 60_000;
        let events = e.tick();
        assert_eq!(e.platform.killed, vec![11, 11]);
        assert!(e.status().in_break_ids.is_empty());
        assert!(events.contains(&Event::BreakEnded {
            id: "s9".to_string()
        }));
    }

    /// Allowance: a running piece pauses the block, the engine closes it by itself when the
    /// budget is used up (and saves that), with AllowanceStarted and AllowanceEnded events and
    /// a status row. A reloaded engine keeps the used-up budget.
    #[test]
    fn allowance_piece_pauses_then_ends_by_itself() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            let mut s = at_schedule("sa", "l1", T0, T0 + 30 * MIN);
            s.allowance_min = Some(2);
            st.schedules.push(s);
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(11, "/opt/games/game")]);
        anchor_now(&mut e, T0);
        e.tick();
        assert_eq!(e.platform.killed, vec![11]);

        let now = e.trusted_now();
        let boot = e.boot_id.clone();
        lock::apply(
            &mut e.state,
            lock::Change::StartAllowance {
                schedule_id: "sa".to_string(),
            },
            now,
            &boot,
        )
        .expect("start the allowance");
        e.platform.mono += 1_000;
        let events = e.tick();
        assert_eq!(e.platform.killed.len(), 1, "no kill during the piece");
        assert!(events.contains(&Event::AllowanceStarted {
            id: "sa".to_string()
        }));
        let row = &e.status().allowance[0];
        assert!(row.running);
        assert_eq!(row.budget_ms, 120_000);
        assert!(e.status().locked, "a running piece keeps the lock");

        // 2 minutes later the budget is used up: the engine ends the piece and enforces.
        e.platform.mono += 120_000;
        let events = e.tick();
        assert_eq!(e.platform.killed, vec![11, 11]);
        assert!(events.contains(&Event::AllowanceEnded {
            id: "sa".to_string()
        }));
        let row = &e.status().allowance[0];
        assert!(!row.running);
        assert_eq!(row.used_ms, 120_000);

        // The used-up budget is on disk: a new engine refuses a new piece.
        let mut b = engine_with(&dir, BOOT1, vec![proc(11, "/opt/games/game")]);
        anchor_now(&mut b, T0 + 3 * MIN);
        assert_eq!(b.state.allowance_use[0].used_ms, 120_000);
        let now = b.trusted_now();
        assert!(lock::apply(
            &mut b.state,
            lock::Change::StartAllowance {
                schedule_id: "sa".to_string(),
            },
            now,
            BOOT1,
        )
        .is_err());
    }

    /// R3: windowed non-exempt processes become recent apps, newest first, at most 50; exempt,
    /// session-0 and windowless processes never appear.
    #[test]
    fn r03_add_recent_app() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.recent.push(app("/home/u/apps/old-app"));
        });
        let mut procs = vec![
            proc(11, "/opt/games/game"),      // newest windowed app
            proc(12, "/opt/games/game"),      // second window, same path
            proc(13, "/usr/bin/gnome-shell"), // system exempt
            session0(proc(14, "/home/u/apps/hidden")),
            windowless(proc(15, "/home/u/apps/headless")),
        ];
        for i in 0..55 {
            procs.push(proc(
                100 + u32::try_from(i).expect("pid fits"),
                &format!("/home/u/apps/app-{i:02}"),
            ));
        }
        let mut e = engine_with(&dir, BOOT1, procs);

        e.tick();

        // 56 fresh candidates, capped at 50: nothing spills, the old app is pushed out.
        let recent = &e.state.recent;
        assert_eq!(recent.len(), 50);
        assert_eq!(recent[0], app("/opt/games/game"));
        assert_eq!(recent[1], app("/home/u/apps/app-00"));
        assert!(!recent.iter().any(|a| a.path == "/usr/bin/gnome-shell"));
        assert!(!recent.iter().any(|a| a.path == "/home/u/apps/hidden"));
        assert!(!recent.iter().any(|a| a.path == "/home/u/apps/headless"));
        assert!(!recent.iter().any(|a| a.path == "/home/u/apps/old-app"));

        // Apps seen earlier stay in the list after they stop, behind the running ones (R3).
        e.platform.procs.truncate(1);
        e.tick();
        let recent = &e.state.recent;
        assert_eq!(recent[0], app("/opt/games/game"));
        assert!(recent.iter().any(|a| a.path == "/home/u/apps/app-48"));
    }

    /// R47 (lead addendum): with the dev scope set, a session-0 process under the scope is
    /// enforced, and a process outside the scope is never touched.
    #[cfg(feature = "dev-escape")]
    #[test]
    fn r47_test_scope_debug_only() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list(
                "l1",
                &["/var/lib/exile-test/fixtures/allowed/ide"],
            ));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 30 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(
            &dir,
            BOOT1,
            vec![
                session0(proc(21, "/var/lib/exile-test/fixtures/game")),
                proc(22, "/usr/bin/outside-game"),
            ],
        );
        e.set_scope(Some(DEV_SCOPE_LINUX.to_string()));
        anchor_now(&mut e, T0);

        e.tick();

        // The in-scope session-0 process was forced to session 1 and killed.
        assert_eq!(e.platform.killed, vec![21]);
        // The outside-scope process would be blocked but is never touched.
        assert!(!e.platform.killed.contains(&22));
        assert!(!e.platform.minimized.contains(&22));
    }

    /// R52 regression (lead review): a resume jump seen by `tick` keeps a resync due until a new
    /// anchor arrives, even after later ticks (the time thread polls less often than the tick).
    #[test]
    fn r52_resume_jump_survives_later_ticks() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let (store, load) = open_store(tmp.path());
        let mut e = Engine::new(linux_platform(BOOT1, Vec::new()), store, load, INSTALL);
        e.set_anchor(Anchor {
            utc: T0,
            mono: 1_000,
            boot_id: BOOT1.to_string(),
        });
        e.platform.mono = 2_000;
        e.tick();
        assert!(!e.needs_time());
        e.platform.mono = 2_000 + 120_000; // two minutes asleep
        e.tick();
        e.platform.mono += 500;
        e.tick();
        assert!(e.needs_time());
        e.set_anchor(Anchor {
            utc: T0 + 121_500,
            mono: e.platform.mono,
            boot_id: BOOT1.to_string(),
        });
        assert!(!e.needs_time());
    }

    /// R38: idle ticks (nothing enforcing or about to start) skip the process snapshot: 10 ticks
    /// 500 ms apart take at most two snapshots, the first one and one 5 s later.
    #[test]
    fn r38_idle_tick_skips_snapshot() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let (store, load) = open_store(tmp.path());
        assert!(matches!(load, LoadResult::Fresh));
        let mut e = Engine::new(
            linux_platform(BOOT1, vec![proc(1, "/opt/games/game")]),
            store,
            load,
            INSTALL,
        );
        anchor_now(&mut e, T0);

        for _ in 0..10 {
            e.platform.mono += 500;
            e.tick();
        }

        assert!(
            e.platform.snapshots <= 2,
            "10 idle ticks took {} snapshots",
            e.platform.snapshots
        );
        // Idle means nothing enforces, so nothing is killed either.
        assert!(e.platform.killed.is_empty());
    }

    /// R38: while a schedule enforces, every tick still snapshots (R1, R2, R12 timing unchanged).
    #[test]
    fn r38_enforcing_tick_snapshots_every_time() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 30 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(3, "/opt/games/game")]);
        anchor_now(&mut e, T0);

        for _ in 0..10 {
            e.platform.mono += 500;
            e.tick();
        }

        assert_eq!(e.platform.snapshots, 10);
        assert_eq!(e.platform.killed.len(), 10);
    }

    /// R38: a schedule that starts between two ticks gets a snapshot on the first tick after its
    /// start — no 5 s delay after a block starts (R12: kill within 1 s). The ticks shortly
    /// before the start snapshot too, because the start is within the 6 s lookahead.
    #[test]
    fn r38_block_start_snapshots_at_once() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            // The block starts 1.2 s after the anchor: between the second and the third tick.
            st.schedules
                .push(at_schedule("s1", "l1", T0 + 1_200, T0 + 30 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(3, "/opt/games/game")]);
        anchor_now(&mut e, T0);

        // Tick at T0 + 0.5 s: before the start, but it starts within the 6 s lookahead.
        e.platform.mono += 500;
        e.tick();
        // Tick at T0 + 1.0 s: still before the start, still within the lookahead.
        e.platform.mono += 500;
        e.tick();
        // Tick at T0 + 1.5 s: the block started between the last two ticks; this tick must
        // snapshot at once and kill.
        e.platform.mono += 500;
        let events = e.tick();

        assert_eq!(
            e.platform.snapshots, 3,
            "every tick around a block start snapshots"
        );
        assert_eq!(
            e.platform.killed,
            vec![3],
            "the block that started must kill on the first tick after it"
        );
        assert!(events.contains(&Event::BlockStarted {
            id: "s1".to_string()
        }));
    }

    /// R38: the boot id is read once, in `new`; the ticks never read it again (a boot id cannot
    /// change while the process lives, R8 — a fake reboot builds a new engine).
    #[test]
    fn r38_boot_id_read_once() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let (store, load) = open_store(tmp.path());
        assert!(matches!(load, LoadResult::Fresh));
        let mut e = Engine::new(linux_platform(BOOT1, Vec::new()), store, load, INSTALL);
        anchor_now(&mut e, T0);

        for _ in 0..10 {
            e.platform.mono += 500;
            e.tick();
        }

        assert!(
            e.platform.boot_reads.get() <= 1,
            "boot_id was read {} times; it must be read once in new",
            e.platform.boot_reads.get()
        );
    }
    /// RT7L-04: the lookahead must cover the 5 s idle-snapshot cadence. A block that starts
    /// 5.5 s out sits inside one idle-snapshot span, so the start still gets a kill on the
    /// first tick after it (R12), not up to 5 s after the snapshot cadence caught up.
    #[test]
    fn rt7l_04_lookahead_covers_idle_cadence() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            // The block starts 5.5 s after the anchor: outside the old 2 s lookahead, inside
            // the 5 s idle-snapshot span the tick could otherwise sleep through.
            st.schedules
                .push(at_schedule("s1", "l1", T0 + 5_500, T0 + 30 * MIN));
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(3, "/opt/games/game")]);
        anchor_now(&mut e, T0);
        // The tick at +1.0 s is idle, but the start at +5.5 s is within the idle
        // cadence: its snapshot must already be on every tick from now.
        e.platform.mono += 500;
        e.tick();
        e.platform.mono += 500;
        e.tick();
        assert_eq!(e.platform.snapshots, 2);
        // The block starts at +5.5 s; the kill comes on the first tick it is active.
        e.platform.mono += 4_500;
        e.tick();
        assert_eq!(e.platform.killed, vec![3]);
    }

    /// Part 2 (Micromanager parity): the apps the engine closes or minimized land in
    /// `recent_blocked`, newest first, one row per pid, with one `AppBlocked` per pid for the
    /// journal. System-exempt apps never appear.
    #[test]
    fn part2_recent_blocked_lists_closed_apps_newest_first() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.lists
                .push(block_list("lb", &["/opt/games/game", "/opt/apps/other"]));
            st.schedules
                .push(at_schedule("s1", "lb", T0, T0 + 30 * MIN));
        });
        let mut e = engine_with(
            &dir,
            BOOT1,
            vec![
                proc(3, "/opt/games/game"),
                proc(4, "/opt/apps/other"),
                proc(5, "/usr/bin/gnome-shell"),
            ],
        );
        anchor_now(&mut e, T0);

        let events = e.tick();

        let rows = &e.status().recent_blocked;
        assert_eq!(rows.len(), 2, "exactly one row per pid");
        // plan acts by pid, so the higher pid acts last and is the newest: it sits first.
        assert_eq!(rows[0].name, "other");
        assert_eq!(rows[0].path, "/opt/apps/other");
        assert_eq!(
            rows[1],
            ipc::BlockedApp {
                name: "game".to_string(),
                path: "/opt/games/game".to_string(),
                at: T0,
            }
        );
        assert_eq!(
            events
                .iter()
                .filter(|ev| matches!(ev, Event::AppBlocked { .. }))
                .count(),
            2,
            "one AppBlocked per pid"
        );
        assert_eq!(e.platform.minimized, Vec::<u32>::new());
        assert_eq!(e.platform.killed, vec![3, 4]);

        // The rows live in memory only: the saved state never holds them. (state.recent is
        // R3's recent-apps list of windowed apps; it is not this list.)
        let sealed = exile_core::state::seal(&e.state, b"engine-part2-key");
        assert!(
            !sealed.contains("recent_blocked"),
            "the sealed state leaked"
        );
    }

    /// Part 2: a pid closed before keeps one row: when it is touched again its row refreshes
    /// and moves to the front, and the journal gets no second line for it.
    #[test]
    fn part2_one_row_and_one_event_per_pid() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.lists
                .push(block_list("lb", &["/opt/games/game", "/opt/apps/other"]));
            st.schedules
                .push(at_schedule("s1", "lb", T0, T0 + 30 * MIN));
            // Minimize first, so the re-touch below is a minimize and not a kill.
            st.settings.action = BlockAction::Minimize;
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(3, "/opt/games/game")]);
        anchor_now(&mut e, T0);
        let events = e.tick();
        assert_eq!(
            events
                .iter()
                .filter(|ev| matches!(ev, Event::AppBlocked { .. }))
                .count(),
            1,
            "one AppBlocked for the one closed pid"
        );
        assert_eq!(e.status().recent_blocked.len(), 1);
        assert_eq!(e.platform.minimized, vec![3]);

        // The same pid, one minute later: the row refreshes, no second event.
        e.platform.mono += MIN;
        let events = e.tick();
        let rows = &e.status().recent_blocked;
        assert_eq!(rows.len(), 1, "still one row per pid");
        assert_eq!(rows[0].name, "game");
        assert_eq!(rows[0].at, T0 + MIN, "the row carries the newest instant");
        assert_eq!(
            events
                .iter()
                .filter(|ev| matches!(ev, Event::AppBlocked { .. }))
                .count(),
            0,
            "one AppBlocked per pid, never two"
        );
    }

    /// Part 2: the ring keeps the newest 20 and drops the oldest.
    #[test]
    fn part2_recent_blocked_keeps_the_newest_20() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            // One block entry per app file: 30 processes, each on the list.
            let paths: Vec<String> = (0..30).map(|i| format!("/opt/games/app-{i:02}")).collect();
            let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            st.lists.push(block_list("lb", &refs));
            st.schedules
                .push(at_schedule("s1", "lb", T0, T0 + 30 * MIN));
        });
        let mut procs: Vec<ProcessInfo> = Vec::new();
        for i in 0..30 {
            procs.push(proc(
                100 + u32::try_from(i).expect("pid fits"),
                &format!("/opt/games/app-{i:02}"),
            ));
        }
        let mut e = engine_with(&dir, BOOT1, procs);
        anchor_now(&mut e, T0);

        let events = e.tick();

        let rows = &e.status().recent_blocked;
        assert_eq!(rows.len(), 20);
        assert_eq!(rows[0].name, "app-29");
        assert_eq!(rows[19].name, "app-10");
        assert_eq!(
            events
                .iter()
                .filter(|ev| matches!(ev, Event::AppBlocked { .. }))
                .count(),
            30,
            "the journal holds one line per closed pid, capped or not"
        );
    }

    /// Part 2: with trusted time unknown (no anchor for this boot) a row's `at` is 0, and the
    /// block still enforces (R26: the policy fail-closes), so the rows are still filled.
    #[test]
    fn part2_rows_at_0_when_trusted_time_is_unknown() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(block_list("lb", &["/opt/games/game"]));
            st.schedules
                .push(at_schedule("s1", "lb", T0, T0 + 30 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(3, "/opt/games/game")]);
        // No anchor for this boot: trusted time stays unknown after a reboot (R27).

        let events = e.tick();

        let status = e.status();
        assert!(status.locked);
        assert!(!status.time_ok);
        assert_eq!(status.trusted_now, None);
        assert_eq!(status.recent_blocked[0].at, 0);
        assert_eq!(status.recent_blocked[0].name, "game");
        assert_eq!(
            events
                .iter()
                .filter(|ev| matches!(ev, Event::AppBlocked { .. }))
                .count(),
            1
        );
    }

    /// Part 2: allowed and system-exempt apps are never closed, so they never get a row.
    #[test]
    fn part2_allowed_and_exempt_apps_get_no_row() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 30 * MIN));
        });
        let mut e = engine_with(
            &dir,
            BOOT1,
            vec![
                proc(6, "/home/u/ide"),          // allowed
                proc(7, "/usr/bin/gnome-shell"), // system exempt (R45)
            ],
        );
        anchor_now(&mut e, T0);

        let events = e.tick();

        assert!(e.status().recent_blocked.is_empty());
        assert!(e.platform.killed.is_empty());
        assert!(e.platform.minimized.is_empty());
        assert!(!events
            .iter()
            .any(|ev| matches!(ev, Event::AppBlocked { .. })));
    }

    /// Service finding 7 (22 Nov 2026): a helper that comes back with a new pid after each
    /// close is still closed every time, but its app file gets one row and one AppBlocked
    /// per minute, not one per pid.
    #[test]
    fn r14_relaunching_app_one_event_per_minute() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists
                .push(block_list("lb", &["/opt/games/game", "/opt/apps/other"]));
            st.schedules
                .push(at_schedule("s1", "lb", T0, T0 + 30 * MIN));
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(100, "/opt/games/game")]);
        anchor_now(&mut e, T0);
        fn blocked(events: &[Event]) -> usize {
            events
                .iter()
                .filter(|ev| matches!(ev, Event::AppBlocked { .. }))
                .count()
        }

        // 2 ticks a second for 59.5 s, a new pid each tick: every pid is closed.
        let mut total = blocked(&e.tick());
        for i in 1..120u32 {
            e.platform.procs = vec![proc(100 + i, "/opt/games/game")];
            e.platform.mono += 500;
            total += blocked(&e.tick());
        }
        assert_eq!(e.platform.killed.len(), 120, "every relaunch is closed");
        assert_eq!(total, 1, "one AppBlocked in the first minute");
        assert_eq!(
            e.status().recent_blocked.len(),
            1,
            "one row in the first minute"
        );

        // 60 s after the first event the next pid gets one row and one event again.
        e.platform.procs = vec![proc(500, "/opt/games/game")];
        e.platform.mono += 500;
        assert_eq!(blocked(&e.tick()), 1, "the next minute gets its own event");
        assert_eq!(e.status().recent_blocked.len(), 2);

        // Another app file is not held back by the first one.
        e.platform.procs = vec![proc(600, "/opt/games/game"), proc(601, "/opt/apps/other")];
        e.platform.mono += 500;
        assert_eq!(blocked(&e.tick()), 1, "only the other app file is new");
        assert_eq!(e.platform.killed.len(), 123);
    }

    /// Fix 3 (21 Nov 2026, R52): a kill the platform refused (Windows refuses pid 0 and 4, and
    /// a protected process) is no close: no "Recently blocked" row and no notice. The next
    /// tick tries again, and the row and the notice come with the first kill that works.
    #[test]
    fn r14_failed_kill_is_not_recorded() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(block_list("lb", &["/opt/games/game"]));
            st.schedules
                .push(at_schedule("s1", "lb", T0, T0 + 30 * MIN));
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(3, "/opt/games/game")]);
        anchor_now(&mut e, T0);
        e.platform.kill_ok = false;

        let events = e.tick();

        assert_eq!(e.platform.killed, vec![3], "the kill was tried");
        assert!(
            e.status().recent_blocked.is_empty(),
            "a refused kill gets no row"
        );
        assert!(!events
            .iter()
            .any(|ev| matches!(ev, Event::AppBlocked { .. })));

        // The same block, a minimize that finds no window and a kill that fails: no row.
        e.state.settings.action = BlockAction::Minimize;
        e.platform.procs = vec![windowless(proc(4, "/opt/games/game"))];
        e.platform.mono += 500;
        let events = e.tick();
        assert!(e.status().recent_blocked.is_empty());
        assert!(!events
            .iter()
            .any(|ev| matches!(ev, Event::AppBlocked { .. })));

        // The kill works on the next tick: one row and one notice.
        e.platform.kill_ok = true;
        e.platform.mono += 500;
        let events = e.tick();
        assert_eq!(e.status().recent_blocked.len(), 1);
        assert_eq!(
            events
                .iter()
                .filter(|ev| matches!(ev, Event::AppBlocked { .. }))
                .count(),
            1
        );
    }

    /// Fix 3 (21 Nov 2026, R52): a process whose session lookup failed (the platform reports
    /// `SESSION_UNKNOWN`) is not enforceable: it is not killed and not recorded. Before the
    /// fix it counted as a user session.
    #[test]
    fn r45_unknown_session_is_skipped() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(block_list("lb", &["/opt/games/game"]));
            st.schedules
                .push(at_schedule("s1", "lb", T0, T0 + 30 * MIN));
        });
        let mut unknown = proc(3, "/opt/games/game");
        unknown.session = exile_core::model::SESSION_UNKNOWN;
        let mut e = engine_with(&dir, BOOT1, vec![unknown]);
        anchor_now(&mut e, T0);

        let events = e.tick();

        assert!(e.platform.killed.is_empty());
        assert!(e.status().recent_blocked.is_empty());
        assert!(!events
            .iter()
            .any(|ev| matches!(ev, Event::AppBlocked { .. })));
    }

    /// A snapshot platform that records whether the engine lock was free while it ran.
    struct ProbeSnapper {
        engine: std::sync::Arc<std::sync::Mutex<Engine<FakePlatform>>>,
        procs: Vec<ProcessInfo>,
        lock_free_during_snapshot: Vec<bool>,
    }

    impl Platform for ProbeSnapper {
        fn os(&self) -> Os {
            Os::Linux
        }
        fn snapshot(&mut self) -> Vec<ProcessInfo> {
            let free = self.engine.try_lock().is_ok();
            self.lock_free_during_snapshot.push(free);
            self.procs.clone()
        }
        fn minimize(&mut self, _pid: u32) -> bool {
            false
        }
        fn kill(&mut self, _pid: u32) -> bool {
            false
        }
        fn mono_ms(&self) -> i64 {
            0
        }
        fn awake_ms(&self) -> i64 {
            0
        }
        fn boot_id(&self) -> String {
            String::new()
        }
        fn chrome_hashes(&mut self) -> Vec<String> {
            Vec::new()
        }
    }

    /// Fix 7 (21 Nov 2026, R52): the window froze because the tick held the engine lock while
    /// it took the process snapshot, so every pipe request waited for it. The service tick
    /// now takes the snapshot with the lock free, then locks to decide and act: the blocked
    /// app is still killed by the engine's own platform in the same tick.
    #[test]
    fn r34_snapshot_runs_outside_the_engine_lock() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(block_list("lb", &["/opt/games/game"]));
            st.schedules
                .push(at_schedule("s1", "lb", T0, T0 + 30 * MIN));
        });
        let mut e = engine_with(&dir, BOOT1, Vec::new());
        anchor_now(&mut e, T0);
        let engine = std::sync::Arc::new(std::sync::Mutex::new(e));
        let mut snapper = ProbeSnapper {
            engine: std::sync::Arc::clone(&engine),
            procs: vec![proc(3, "/opt/games/game")],
            lock_free_during_snapshot: Vec::new(),
        };

        let events = tick_unlocked(&engine, &mut snapper);

        assert_eq!(
            snapper.lock_free_during_snapshot,
            vec![true],
            "one snapshot, taken while the engine lock was free"
        );
        let e = engine.lock().expect("engine lock");
        assert_eq!(e.platform.killed, vec![3], "the engine still acts on it");
        assert_eq!(
            e.platform.snapshots, 0,
            "the engine's platform took no snapshot"
        );
        assert!(events
            .iter()
            .any(|ev| matches!(ev, Event::AppBlocked { .. })));
    }
}

/// RT2-03: the script hosts of this machine as paths, hashed once at start. Linux lists the
/// fixed shells and interpreters, every `/usr/bin/python3*` and `/usr/bin/python`, and the
/// GNU loaders; Windows lists the system script hosts in System32 and SysWOW64.
#[cfg(not(test))]
fn host_files(os: Os) -> Vec<String> {
    let mut files: Vec<String> = Vec::new();
    match os {
        Os::Linux => {
            const HOSTS: [&str; 11] = [
                "/bin/sh",
                "/bin/dash",
                "/bin/bash",
                "/usr/bin/dash",
                "/usr/bin/bash",
                "/usr/bin/zsh",
                "/usr/bin/fish",
                "/usr/bin/perl",
                "/usr/bin/ruby",
                "/usr/bin/node",
                "/usr/bin/pwsh",
            ];
            files.extend(HOSTS.iter().map(|s| s.to_string()));
            // Every /usr/bin/python3* and /usr/bin/python.
            if let Ok(rd) = std::fs::read_dir("/usr/bin") {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name == "python" || name.starts_with("python3") {
                        files.push(format!("/usr/bin/{name}"));
                    }
                }
            }
            // The GNU and musl loaders (RT2-01).
            files.extend(
                [
                    "/lib64/ld-linux-x86-64.so.2",
                    "/lib/ld-linux-aarch64.so.1",
                    "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                    "/lib/ld-musl-x86_64.so.1",
                    "/lib/ld-musl-aarch64.so.1",
                ]
                .iter()
                .map(|s| s.to_string()),
            );
        }
        Os::Windows => {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
            const HOST_NAMES: [&str; 4] = [
                "cmd.exe",
                "WindowsPowerShell\\v1.0\\powershell.exe",
                "wscript.exe",
                "cscript.exe",
            ];
            for dir in ["System32", "SysWOW64"] {
                for name in HOST_NAMES {
                    files.push(format!("{root}\\{dir}\\{name}"));
                }
            }
            // PowerShell 7 installs outside System32.
            let pf =
                std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string());
            files.push(format!("{pf}\\PowerShell\\7\\pwsh.exe"));
        }
    }
    files
}

/// SHA-256 hex of a file, symlinks resolved first; `None` when it cannot be read.
/// A missing or unreadable host is skipped, never a panic and never a failed start (R2).
#[cfg(not(test))]
fn file_sha256_hex(path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let real = std::fs::canonicalize(path).ok()?;
    let mut f = std::fs::File::open(real).ok()?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(hex::encode(h.finalize()))
}

/// RT2-03: the SHA-256 of every host file that exists, deduplicated. Files that are
/// missing or cannot be read are skipped.
#[cfg(not(test))]
fn host_hashes_on_disk(os: Os) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in host_files(os) {
        if let Some(h) = file_sha256_hex(&f) {
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

/// In a unit-test build the engine keeps an empty list (fake platforms are unaffected).
#[cfg(test)]
fn host_hashes_on_disk(_os: Os) -> Vec<String> {
    Vec::new()
}
