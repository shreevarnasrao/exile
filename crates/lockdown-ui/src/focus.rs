//! The focus features of the window (spec addendum of 21 Nov 2026): Focus again, the
//! intention, the focus stats, the Start summary that names what will close, the Status
//! hero with its countdown, the reasons of Recently blocked, the quick end times and the
//! date and time pickers, and the blocked-app card of the background process.
//!
//! Every function here only reads the state and the status; nothing decides a block. A start
//! still goes through `AppVM::start_now` and its confirm (R19).

use lockdown_core::{
    ipc::{BlockedApp, Status},
    ist,
    model::{
        AllowanceUse, AppList, Breaks, EndRule, ListKind, Millis, Os, ProcessInfo, Schedule, State,
        DEFAULT_WINDOWS_DIR,
    },
    policy::{decide, PolicyInput, Verdict},
    schedule,
};

use crate::backend::ist_clock_words;
use crate::vm::{app_label, friendly, friendly_date, length_words, AppVM};

const MIN_MS: Millis = 60_000;
const DAY_MS: Millis = 86_400_000;

fn now_millis() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as Millis)
        .unwrap_or(0)
}

fn same_path(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// The file name of a path, in lower case, without `.exe`.
fn stem_lower(name_or_path: &str) -> String {
    let base = name_or_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name_or_path)
        .to_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

/// True for a Chrome program by its file name (R44's name rule; the service checks more).
pub fn is_chrome_name(name: &str) -> bool {
    let s = stem_lower(name);
    s == "chrome" || s.starts_with("google-chrome")
}

/// True when a schedule holds at `t`: in an occurrence and not cancelled. An until-restart
/// block holds from its start.
fn holds_at(s: &Schedule, t: Millis) -> bool {
    if s.cancelled {
        return false;
    }
    match &s.end {
        EndRule::UntilRestart { .. } => t >= s.start,
        EndRule::At { .. } => !schedule::occurrences(s, t, t + 1).is_empty(),
    }
}

/// True when a list holds the app of a blocked row: the same path, or the same file name.
fn list_has(list: &AppList, b: &BlockedApp) -> bool {
    let name = stem_lower(&b.name);
    list.apps
        .iter()
        .any(|a| same_path(&a.path, &b.path) || stem_lower(&a.name) == name)
}

/// Why an app was blocked, in a few words: "Settings lock", "Task Manager lock", "Chrome",
/// "On Games" for a block list, "Not on Coding" for an allow list, else nothing.
pub fn blocked_reason(state: &State, b: &BlockedApp) -> String {
    match app_label(&b.name).as_str() {
        "Windows Settings" => return "Settings lock".to_string(),
        "Task Manager" => return "Task Manager lock".to_string(),
        _ => {}
    }
    if is_chrome_name(&b.name) {
        return "Chrome".to_string();
    }
    let lists: Vec<&AppList> = state
        .schedules
        .iter()
        .filter(|s| holds_at(s, b.at))
        .filter_map(|s| state.lists.iter().find(|l| l.id == s.list_id))
        .collect();
    if let Some(l) = lists
        .iter()
        .find(|l| l.kind == ListKind::Block && list_has(l, b))
    {
        return format!("On {}", l.name);
    }
    if let Some(l) = lists
        .iter()
        .find(|l| l.kind == ListKind::Allow && !list_has(l, b))
    {
        return format!("Not on {}", l.name);
    }
    String::new()
}

/// True for a helper of Windows itself that the user never opened: a program in the Windows
/// folder that is not one of the tools Lockdown locks on purpose.
pub fn is_system_noise(name: &str, path: &str) -> bool {
    if name.trim().is_empty() {
        return true;
    }
    let p = path.to_lowercase().replace('/', "\\");
    if !p.contains(":\\windows\\") {
        return false;
    }
    let kept = [
        "systemsettings",
        "taskmgr",
        "regedit",
        "mmc",
        "cmd",
        "powershell",
        "notepad",
        "mspaint",
        "control",
        "msedge",
    ];
    !kept.contains(&stem_lower(name).as_str())
}

// ---- times ----

/// The IST midnight that starts the day of `t`.
fn day_start(t: Millis) -> Millis {
    let (y, mo, d, _, _) = ist::ist_parts(t);
    ist::from_ist(y, mo, d, 0, 0)
}

/// The IST Monday midnight that starts the week of `t`.
fn week_start(t: Millis) -> Millis {
    let (_, _, _, wd, _) = ist::ist_parts(t);
    day_start(t) - i64::from(wd) * DAY_MS
}

/// The work time of an occurrence that started at `occ`, from `a` to `b`: all of it with
/// no breaks, else the work spans of the Pomodoro cycle only (R9).
fn work_between(breaks: Option<Breaks>, occ: Millis, a: Millis, b: Millis) -> Millis {
    if b <= a {
        return 0;
    }
    let Some(br) = breaks else {
        return b - a;
    };
    let w = i64::from(br.work_min) * MIN_MS;
    let cycle = w + i64::from(br.break_min) * MIN_MS;
    if cycle <= 0 {
        return b - a;
    }
    let upto = |t: Millis| {
        let e = (t - occ).max(0);
        (e / cycle) * w + (e % cycle).min(w)
    };
    upto(b) - upto(a)
}

/// The focus numbers of Status: the time blocks held today and this week (breaks and the
/// spent allowance left out), and the blocks that ended this week. Test blocks do not count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub today_ms: Millis,
    pub week_ms: Millis,
    pub done_week: u32,
}

/// The focus numbers at `now`. An until-restart block counts only while it holds now
/// (`active` holds the ids the status names), since its real end is not known after.
pub fn focus_stats(state: &State, active: &[String], now: Millis) -> Stats {
    let today = day_start(now);
    let week = week_start(now);
    let mut out = Stats::default();
    for s in &state.schedules {
        if s.test_mode || s.cancelled {
            continue;
        }
        let occs: Vec<(Millis, Millis)> = match &s.end {
            EndRule::UntilRestart { .. } => {
                if active.contains(&s.id) && s.start < now {
                    vec![(s.start, now)]
                } else {
                    Vec::new()
                }
            }
            EndRule::At { .. } => schedule::occurrences(s, week, now),
        };
        for (st, en) in occs {
            let used = allowance_used(&state.allowance_use, &s.id, st, now);
            let span = |from: Millis| {
                let a = st.max(from);
                let b = en.min(now);
                let work = work_between(s.breaks, st, a, b);
                // The spent allowance is free time: it leaves the count, never below zero.
                if st >= from {
                    (work - used).max(0)
                } else {
                    work
                }
            };
            out.week_ms += span(week);
            out.today_ms += span(today);
            if en <= now && en > week && matches!(s.end, EndRule::At { .. }) {
                out.done_week += 1;
            }
        }
    }
    out
}

fn allowance_used(uses: &[AllowanceUse], id: &str, occ: Millis, now: Millis) -> Millis {
    uses.iter()
        .find(|u| u.schedule_id == id && u.occurrence_start == occ)
        .map_or(0, |u| schedule::allowance_used_at(u, now) as Millis)
}

/// A focus time in words: `0 min`, `45 min`, `2 h 10 min`, `12 h`.
pub fn focus_words(ms: Millis) -> String {
    let m = (ms.max(0) / MIN_MS) as u32;
    match (m / 60, m % 60) {
        (0, mm) => format!("{mm} min"),
        (h, 0) => format!("{h} h"),
        (h, mm) => format!("{h} h {mm} min"),
    }
}

/// The big countdown of Status: `42:18`, or `1:42:18` from one hour up. Never negative.
pub fn countdown(left_ms: Millis) -> String {
    let s = left_ms.max(0) / 1000;
    let (h, m, sec) = (s / 3600, (s % 3600) / 60, s % 60);
    if h > 0 {
        format!("{h}:{m:02}:{sec:02}")
    } else {
        format!("{m}:{sec:02}")
    }
}

/// "until 3:40 PM" for today, else "until Tomorrow 9:00 AM" or "until Thu 26 Nov, 9:00 AM".
/// True when a block starts more than a minute after `now`: its confirm closes no app yet
/// and names its start.
pub fn starts_later(s: &Schedule, now: Millis) -> bool {
    s.start > now + MIN_MS
}

pub fn until_words(end: Millis, now: Millis, use_24h: bool) -> String {
    if friendly_date(end, now) == "Today" {
        format!("until {}", ist_clock_words(end, use_24h))
    } else {
        format!("until {}", friendly(end, now, use_24h))
    }
}

// ---- the Status hero ----

/// The block Status shows big: the list, the kind, the end, the intention, the break state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hero {
    pub id: String,
    pub list: String,
    pub allow: bool,
    pub is_test: bool,
    /// `None` for an until-restart block.
    pub end: Option<Millis>,
    pub intention: String,
    pub in_break: bool,
    /// "Next break in 12 min", "Break: back to work in 3 min", or nothing.
    pub phase: String,
}

/// The phase words of a Pomodoro block at `now` (R9).
fn phase_words(s: &Schedule, now: Millis) -> String {
    let Some(b) = s.breaks else {
        return String::new();
    };
    let occ = match &s.end {
        EndRule::UntilRestart { .. } => s.start,
        EndRule::At { .. } => match schedule::occurrences(s, now, now + 1).first() {
            Some((st, _)) => *st,
            None => return String::new(),
        },
    };
    let w = i64::from(b.work_min) * MIN_MS;
    let cycle = w + i64::from(b.break_min) * MIN_MS;
    if cycle <= 0 {
        return String::new();
    }
    let into = (now - occ).max(0) % cycle;
    // The minute the break starts or ends, rounded up so it never says "in 0 min".
    let mins = |ms: Millis| ms.max(0).div_euclid(MIN_MS) + i64::from(ms % MIN_MS != 0);
    if into < w {
        format!("Next break in {} min", mins(w - into).max(1))
    } else {
        format!("Break: back to work in {} min", mins(cycle - into).max(1))
    }
}

/// The block that leads Status: a real block before a test, then the one that ends last
/// (until restart counts as last). `None` when nothing holds.
pub fn hero(st: &Status) -> Option<Hero> {
    let now = st.trusted_now.unwrap_or_else(now_millis);
    let mut ids: Vec<&String> = Vec::new();
    for id in st.enforcing_ids.iter().chain(st.in_break_ids.iter()) {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let best = ids
        .iter()
        .filter_map(|id| st.state.schedules.iter().find(|s| s.id == **id))
        .max_by_key(|s| {
            let end = match &s.end {
                EndRule::At { end } => *end,
                EndRule::UntilRestart { .. } => Millis::MAX,
            };
            (!s.test_mode, end)
        })?;
    let list = st.state.lists.iter().find(|l| l.id == best.list_id);
    // The end of the occurrence that holds now; a repeat's own end is its last day.
    let end = match &best.end {
        EndRule::At { end } => Some(
            schedule::occurrences(best, now, now + 1)
                .first()
                .map_or(*end, |(_, e)| *e),
        ),
        EndRule::UntilRestart { .. } => None,
    };
    Some(Hero {
        id: best.id.clone(),
        list: list.map_or_else(|| best.list_id.clone(), |l| l.name.clone()),
        allow: list.is_some_and(|l| l.kind == ListKind::Allow),
        is_test: best.test_mode,
        end,
        intention: best.intention.clone().unwrap_or_default(),
        in_break: st.in_break_ids.contains(&best.id),
        phase: phase_words(best, now),
    })
}

/// The time left and the intention of the block that holds now, for a notice:
/// ` · 22 min left · Write the report`, or nothing when no block holds.
pub fn notice_tail(st: &Status) -> String {
    let Some(h) = hero(st) else {
        return String::new();
    };
    let now = st.trusted_now.unwrap_or_else(now_millis);
    let mut out = String::new();
    if let Some(end) = h.end {
        out.push_str(" · ");
        out.push_str(&crate::backend::time_left(end, now));
    }
    if !h.intention.is_empty() {
        out.push_str(" · ");
        out.push_str(&h.intention);
    }
    out
}

// ---- the blocked-app card ----

/// One card of the background process: "Chrome blocked", "22 min left · Write the report",
/// and the program file, for its icon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardNote {
    pub title: String,
    pub detail: String,
    pub path: String,
}

/// The cards of one poll: one per app that is new in the recently blocked rows. A row of
/// Windows itself that the user never opened gives none.
pub fn new_cards(prev: &Status, next: &Status) -> Vec<CardNote> {
    let tail = notice_tail(next);
    let detail = tail.trim_start_matches(" · ").to_string();
    let mut out: Vec<CardNote> = Vec::new();
    for b in next
        .recent_blocked
        .iter()
        .filter(|b| !prev.recent_blocked.contains(b))
        .filter(|b| !is_system_noise(&b.name, &b.path))
    {
        let title = format!("{} blocked", app_label(&b.name));
        if out.iter().any(|c| c.title == title) {
            continue;
        }
        out.push(CardNote {
            title,
            detail: detail.clone(),
            path: b.path.clone(),
        });
    }
    out
}

// ---- Focus again ----

/// The words of a block's length and breaks: `Coding · 1 hour · Pomodoro 25/5`.
pub fn block_words(state: &State, s: &Schedule) -> String {
    let list = state
        .lists
        .iter()
        .find(|l| l.id == s.list_id)
        .map_or("a deleted list", |l| l.name.as_str());
    let length = match &s.end {
        EndRule::At { end } => length_words(((end - s.start).max(0) / MIN_MS) as u32),
        EndRule::UntilRestart { .. } => "until restart".to_string(),
    };
    let breaks = match (s.breaks, s.allowance_min) {
        (Some(b), _) => format!(" · Pomodoro {}/{}", b.work_min, b.break_min),
        (None, Some(m)) => format!(" · {m} min allowance"),
        _ => String::new(),
    };
    format!("{list} · {length}{breaks}")
}

impl AppVM {
    /// The block Focus again repeats: the newest real block that has started, on a list
    /// that still exists.
    pub fn last_block(&self) -> Option<&Schedule> {
        let now = self
            .status
            .as_ref()
            .and_then(|st| st.trusted_now)
            .unwrap_or_else(now_millis);
        self.state
            .schedules
            .iter()
            .filter(|s| !s.test_mode && s.start <= now)
            .filter(|s| self.state.lists.iter().any(|l| l.id == s.list_id))
            .max_by_key(|s| s.start)
    }

    /// The words under Focus again: `Coding · 1 hour · Pomodoro 25/5`, or nothing.
    pub fn focus_again_words(&self) -> String {
        self.last_block()
            .map(|s| block_words(&self.state, s))
            .unwrap_or_default()
    }

    /// Focus again: the New block page takes the last block's list, length, breaks and
    /// intention, and Start asks for the same confirm as always (R19). Nothing is sent here.
    pub fn focus_again(&mut self) {
        let Some(last) = self.last_block().cloned() else {
            self.message = Some("No block to repeat yet. Start one first.".to_string());
            return;
        };
        if let Some(i) = self.state.lists.iter().position(|l| l.id == last.list_id) {
            self.set_start_list(i as i32);
        }
        match &last.end {
            EndRule::At { end } => {
                let m = ((end - last.start).max(MIN_MS) / MIN_MS).min(525_600) as i32;
                self.set_preset(m);
            }
            // Until restart is gone for new blocks (owner, 23 Nov 2026): the length stays.
            EndRule::UntilRestart { .. } => {}
        }
        match (last.breaks, last.allowance_min) {
            (Some(b), _) => self.set_breaks(b.work_min.to_string(), b.break_min.to_string()),
            (None, Some(m)) => self.set_allowance_min(m.to_string()),
            _ => self.set_break_mode(0),
        }
        self.set_intention(last.intention.clone().unwrap_or_default());
        self.tab = crate::vm::Tab::Start;
        self.start_now();
    }

    /// True when Status offers Focus again: a block to repeat, and no real block holds now.
    pub fn can_focus_again(&self) -> bool {
        let busy = self
            .status
            .as_ref()
            .and_then(hero)
            .is_some_and(|h| !h.is_test);
        !busy && self.last_block().is_some()
    }

    // ---- the Start summary ----

    pub(crate) fn clock_now(&self) -> Millis {
        self.status
            .as_ref()
            .and_then(|st| st.trusted_now)
            .unwrap_or_else(now_millis)
    }

    /// The end the Start button would give, when it is a time: `None` for until restart or
    /// fields that give no end.
    pub fn start_end_instant(&self) -> Option<Millis> {
        let now = self.clock_now();
        match self.start_end_kind {
            0 => self
                .start_lasts_minutes()
                .map(|m| now + i64::from(m) * MIN_MS),
            1 => parse_ymd_hm(&self.start_end_date, &self.start_end_time)
                .map(|(y, mo, d, h, mi)| ist::from_ist(y, mo, d, h, mi)),
            _ => None,
        }
    }

    /// The big end time of the Start bar: `4:40 PM`, `Restart`, or a dash.
    pub fn start_end_big(&self) -> String {
        if self.start_end_kind == 2 {
            return "Restart".to_string();
        }
        match self.start_end_instant() {
            Some(t) => ist_clock_words(t, self.state.settings.use_24h),
            None => "--:--".to_string(),
        }
    }

    /// The line under the big end time: `Today · 1 hour`, `Tomorrow · 16 h 20 min`.
    pub fn start_end_caption(&self) -> String {
        if self.start_end_kind == 2 {
            return "When the computer restarts".to_string();
        }
        let now = self.clock_now();
        match self.start_end_instant() {
            Some(t) if t > now => format!(
                "{} · {}",
                friendly_date(t, now),
                // To the nearest minute: the two clock reads lie a few ms apart.
                length_words(((t - now + MIN_MS / 2) / MIN_MS) as u32)
            ),
            Some(_) => "That time is past".to_string(),
            None => "Pick when it ends".to_string(),
        }
    }

    /// The list line of the Start bar: `Coding · Block list`.
    pub fn start_list_line(&self) -> String {
        match self.state.lists.get(self.start_index) {
            Some(l) => format!(
                "{} · {}",
                l.name,
                if l.kind == ListKind::Allow {
                    "Allow list"
                } else {
                    "Block list"
                }
            ),
            None => "No list yet".to_string(),
        }
    }

    /// What else the block stops, from the settings: `Also blocked: Chrome, Settings, Task
    /// Manager.` for a block list, `Every other app closes.` for an allow list.
    pub fn also_blocked_line(&self) -> String {
        match self.state.lists.get(self.start_index) {
            Some(l) => self.also_blocked_of(l),
            None => String::new(),
        }
    }

    /// [`also_blocked_line`] for a given list: the confirm of a change on another
    /// schedule quotes the changed schedule's list (R19, R55).
    pub(crate) fn also_blocked_of(&self, l: &AppList) -> String {
        let set = &self.state.settings;
        let chrome_free = !set.chrome_allowed.is_empty();
        if l.kind == ListKind::Allow {
            let chrome_listed = l.apps.iter().any(|a| is_chrome_name(&a.name));
            return if chrome_listed && !chrome_free {
                "Every other app closes. Chrome closes too until you allow it in Settings."
                    .to_string()
            } else {
                "Every other app closes.".to_string()
            };
        }
        let mut also: Vec<&str> = Vec::new();
        if !chrome_free {
            also.push("Chrome");
        }
        if set.block_settings {
            also.push("Settings");
        }
        if set.block_task_manager {
            also.push("Task Manager");
        }
        if also.is_empty() {
            return String::new();
        }
        format!("Also blocked: {}.", also.join(", "))
    }

    /// The apps open now that the block would close, by name: every open app that is not
    /// on an allow list, or the open apps on a block list. Lockdown and the desktop shell
    /// are never named.
    pub fn will_close(&self) -> Vec<String> {
        match self.state.lists.get(self.start_index) {
            Some(l) => self.will_close_of(l),
            None => Vec::new(),
        }
    }

    /// [`will_close`] on a given list: the confirm of a change on another schedule quotes
    /// the changed schedule's list (R19, R55).
    pub(crate) fn will_close_of(&self, l: &AppList) -> Vec<String> {
        #[cfg(windows)]
        let (os, windows_dir) = (
            Os::Windows,
            std::env::var("SystemRoot").unwrap_or_else(|_| DEFAULT_WINDOWS_DIR.to_string()),
        );
        #[cfg(not(windows))]
        let (os, windows_dir) = (Os::Linux, DEFAULT_WINDOWS_DIR.to_string());
        self.will_close_of_os(l, os, &windows_dir)
    }

    /// [`will_close`] for `os`, for the tests to freeze the OS an allow list is judged on.
    /// Under an allow list an app that is not on it closes only when the service's own rules
    /// close it too, so the essential Windows tools, the system processes, and Task Manager
    /// and Settings with their switches off are not named.
    #[cfg(test)]
    fn will_close_on(&self, os: Os, windows_dir: &str) -> Vec<String> {
        match self.state.lists.get(self.start_index) {
            Some(l) => self.will_close_of_os(l, os, windows_dir),
            None => Vec::new(),
        }
    }

    fn will_close_of_os(&self, l: &AppList, os: Os, windows_dir: &str) -> Vec<String> {
        // The block as the service would judge it: this list alone, enforcing now.
        let mut judged = self.state.clone();
        judged.lists = vec![l.clone()];
        judged.schedules = vec![Schedule {
            id: "will-close".to_string(),
            list_id: l.id.clone(),
            start: 0,
            end: EndRule::At { end: Millis::MAX },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        }];
        let input = PolicyInput {
            state: &judged,
            now: Some(1),
            boot_id: "",
            os,
            install_dir: "",
            windows_dir,
            chrome_hashes: &[],
            host_hashes: &[],
        };
        let service_closes = |path: &str| {
            let p = ProcessInfo {
                pid: 100,
                ppid: 4,
                path: path.to_string(),
                name: path.rsplit(['\\', '/']).next().unwrap_or(path).to_string(),
                original_filename: None,
                product_name: None,
                sha256: None,
                session: 1,
                has_window: true,
                file_user_writable: true,
                microsoft_signed: false,
                cmdline: Vec::new(),
                arg_files: Vec::new(),
                arg_overflow: false,
                signer: None,
            };
            decide(&input, &p) == Verdict::Block
        };
        let mut out: Vec<String> = Vec::new();
        for a in &self.running_apps {
            let stem = stem_lower(&a.path);
            if stem == "lockdown" || stem == "explorer" {
                continue;
            }
            let on = l
                .apps
                .iter()
                .any(|e| same_path(&e.path, &a.path) || stem_lower(&e.name) == stem);
            let closes = match l.kind {
                ListKind::Allow => !on && service_closes(&a.path),
                ListKind::Block => {
                    on || (is_chrome_name(&a.path) && self.state.settings.chrome_allowed.is_empty())
                }
            };
            if closes {
                // The Start menu's name when the scan knows the file, else the file's own.
                let known = self.installed.as_ref().and_then(|apps| {
                    apps.iter()
                        .find(|f| same_path(&f.path, &a.path))
                        .map(|f| f.name.clone())
                });
                let label = known.unwrap_or_else(|| {
                    if a.name.trim().is_empty() {
                        app_label(&stem)
                    } else {
                        a.name.clone()
                    }
                });
                if !out.contains(&label) {
                    out.push(label);
                }
            }
        }
        out
    }

    /// `Open now and will close: Spotify, Discord. Save your work first.`, or nothing.
    pub fn will_close_line(&self) -> String {
        Self::close_line_of(self.will_close())
    }

    /// The same line from the closed app names: the confirm of a change on another
    /// schedule builds it from that schedule's list (R19, R55).
    pub(crate) fn close_line_of(apps: Vec<String>) -> String {
        if apps.is_empty() {
            return String::new();
        }
        let names = if apps.len() > 4 {
            format!("{} and {} more", apps[..4].join(", "), apps.len() - 4)
        } else {
            apps.join(", ")
        };
        format!("Open now and will close: {names}. Save your work first.")
    }

    /// The summary lines of the confirm dialog, from the waiting save: the end in words, the
    /// list and its length and breaks, and the intention.
    pub fn confirm_lines(&self) -> (String, String, String) {
        let now = self.clock_now();
        let use_24h = self.state.settings.use_24h;
        let Some(s) = self.pending_schedule(now) else {
            return Default::default();
        };
        let title = match &s.end {
            // A block that starts later names its start too: "Lock tomorrow 09:00 to 13:00?".
            EndRule::At { end } if starts_later(&s, now) => {
                let start = friendly(s.start, now, use_24h);
                let start = match start.strip_prefix("Today ") {
                    Some(clock) => format!("today {clock}"),
                    None => match start.strip_prefix("Tomorrow ") {
                        Some(clock) => format!("tomorrow {clock}"),
                        None => start,
                    },
                };
                let to = if friendly_date(*end, s.start) == "Today" {
                    ist_clock_words(*end, use_24h)
                } else {
                    friendly(*end, now, use_24h)
                };
                format!("Lock {start} to {to}?")
            }
            EndRule::At { end } => format!("Lock {}?", until_words(*end, now, use_24h)),
            EndRule::UntilRestart { .. } => "Lock until the computer restarts?".to_string(),
        };
        let words = block_words(&self.state, &s);
        let intention = s
            .intention
            .clone()
            .or_else(|| self.intention_now())
            .unwrap_or_default();
        (title, words, intention)
    }

    // ---- the quick end times and the pickers ----

    /// The quick ends of "At a time": 12 PM, 5 PM and 9 PM while they are still ahead today
    /// (at least 15 minutes), and tomorrow 9 AM. Each is the label, the date and the time.
    pub fn end_chips(&self) -> Vec<(String, String, String)> {
        let now = self.clock_now();
        let use_24h = self.state.settings.use_24h;
        let (y, mo, d, _, _) = ist::ist_parts(now);
        let mut out = Vec::new();
        for h in [12u32, 17, 21] {
            let t = ist::from_ist(y, mo, d, h, 0);
            if t >= now + 15 * MIN_MS {
                out.push((
                    hour_words(h, use_24h),
                    format!("{y:04}-{mo:02}-{d:02}"),
                    format!("{h:02}:00"),
                ));
            }
        }
        let (ty, tmo, td, _, _) = ist::ist_parts(day_start(now) + DAY_MS + 12 * 3_600_000);
        out.push((
            format!("Tomorrow {}", hour_words(9, use_24h)),
            format!("{ty:04}-{tmo:02}-{td:02}"),
            "09:00".to_string(),
        ));
        out
    }

    /// One quick end: "At a time" with that date and time.
    pub fn pick_end_chip(&mut self, i: usize) {
        if let Some((_, date, time)) = self.end_chips().into_iter().nth(i) {
            self.start_end_kind = 1;
            self.start_end_date = date;
            self.start_end_time = time;
        }
    }

    /// The quick end that matches the fields now, if one does.
    pub fn end_chip_picked(&self) -> Option<usize> {
        if self.start_end_kind != 1 {
            return None;
        }
        self.end_chips()
            .iter()
            .position(|(_, d, t)| *d == self.start_end_date && *t == self.start_end_time)
    }

    /// A date from the date picker, into the field it was opened for.
    pub fn pick_date(&mut self, target: &str, y: i32, m: i32, d: i32) {
        let s = format!("{y:04}-{m:02}-{d:02}");
        match target {
            "start-end" => {
                self.set_start_end_kind(1);
                self.set_start_end_date(s);
            }
            "sched-start" => self.set_sched_date(s),
            "sched-end" => self.set_sched_end_date(s),
            "repeat-until" => self.set_repeat_until(s),
            _ => {}
        }
    }

    /// A time from the time picker, into the field it was opened for.
    pub fn pick_time(&mut self, target: &str, h: i32, m: i32) {
        let s = format!("{:02}:{:02}", h.clamp(0, 23), m.clamp(0, 59));
        match target {
            "start-end" => {
                self.set_start_end_kind(1);
                self.set_start_end_time(s);
            }
            "sched-start" => self.set_sched_time(s),
            "sched-end" => self.set_sched_end_time(s),
            _ => {}
        }
    }

    /// The focus numbers of Status at the trusted now.
    pub fn stats(&self) -> Stats {
        let now = self.clock_now();
        let active: Vec<String> = self
            .status
            .as_ref()
            .map(|st| {
                st.enforcing_ids
                    .iter()
                    .chain(st.in_break_ids.iter())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        focus_stats(&self.state, &active, now)
    }

    /// The tray's tooltip: `Lockdown · Coding · 42 min left`, or `Lockdown · Not locked`.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn tray_tooltip(&self) -> String {
        let Some(st) = &self.status else {
            return if self.service_down {
                "Lockdown · The service is not running".to_string()
            } else {
                "Lockdown · Connecting…".to_string()
            };
        };
        match hero(st) {
            Some(h) => {
                let now = st.trusted_now.unwrap_or_else(now_millis);
                let left = h.end.map_or_else(
                    || "until restart".to_string(),
                    |e| crate::backend::time_left(e, now),
                );
                let test = if h.is_test { " (test)" } else { "" };
                format!("Lockdown · {}{test} · {left}", h.list)
            }
            None => "Lockdown · Not locked".to_string(),
        }
    }
}

/// `12 PM`, `5 PM`, `9 AM` in the 12-hour clock; `12:00`, `17:00`, `09:00` in the 24-hour one.
pub fn hour_words(h: u32, use_24h: bool) -> String {
    if use_24h {
        return format!("{h:02}:00");
    }
    let (n, ap) = match h {
        0 => (12, "AM"),
        1..=11 => (h, "AM"),
        12 => (12, "PM"),
        _ => (h - 12, "PM"),
    };
    format!("{n} {ap}")
}

/// `YYYY-MM-DD` and `HH:MM` as numbers.
pub fn parse_ymd_hm(date: &str, time: &str) -> Option<(i32, u32, u32, u32, u32)> {
    let (y, rest) = date.trim().split_once('-')?;
    let (mo, d) = rest.split_once('-')?;
    let (h, mi) = time.trim().split_once(':')?;
    let (y, mo, d, h, mi) = (
        y.parse().ok()?,
        mo.parse().ok()?,
        d.parse().ok()?,
        h.parse().ok()?,
        mi.parse().ok()?,
    );
    ((1..=12).contains(&mo) && (1..=31).contains(&d) && h < 24 && mi < 60)
        .then_some((y, mo, d, h, mi))
}

/// The words of a date field on its button: `Today`, `Tomorrow`, `Thu 26 Nov`.
pub fn date_button_words(date: &str, now: Millis) -> String {
    match parse_ymd_hm(date, "12:00") {
        Some((y, mo, d, h, mi)) => friendly_date(ist::from_ist(y, mo, d, h, mi), now),
        None => "Pick a date".to_string(),
    }
}

/// The words of a time field on its button: `5:00 PM` or `17:00`.
pub fn time_button_words(time: &str, use_24h: bool) -> String {
    match parse_ymd_hm("2026-01-01", time) {
        Some((y, mo, d, h, mi)) => ist_clock_words(ist::from_ist(y, mo, d, h, mi), use_24h),
        None => "Pick a time".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::FakeBackend;
    use crate::installed::FoundApp;
    use lockdown_core::{lock::Change, model::AppEntry};

    fn entry(name: &str) -> AppEntry {
        AppEntry {
            path: format!("C:\\apps\\{name}"),
            name: name.into(),
            original_filename: None,
            product_name: None,
            sha256: None,
            size: None,
            signer: None,
        }
    }

    fn sched(id: &str, list: &str, start: Millis, mins: i64) -> Schedule {
        Schedule {
            id: id.into(),
            list_id: list.into(),
            start,
            end: EndRule::At {
                end: start + mins * MIN_MS,
            },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        }
    }

    fn state(kind: ListKind) -> State {
        State {
            lists: vec![AppList {
                id: "l1".into(),
                name: "Coding".into(),
                kind,
                apps: vec![entry("code.exe")],
            }],
            ..State::default()
        }
    }

    fn vm_at(mut st: State, now: Millis) -> AppVM {
        st.last_trusted = Some(now);
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                time_ok: true,
                now: Some(now),
                ..Default::default()
            }),
            st,
        );
        vm.refresh();
        vm
    }

    #[test]
    fn focus_intention_rides_the_block_and_shows_on_status() {
        // The intention goes out with the block (a schedule from the trusted now), after the
        // same confirm (R19), and Status and the notices show it.
        let now = ist::from_ist(2026, 11, 21, 10, 0);
        let mut vm = vm_at(state(ListKind::Block), now);
        vm.set_intention("  Write the report  ".into());
        vm.set_preset(60);
        vm.start_now();
        assert!(vm.confirm_needed(), "the confirm comes first");
        let (title, words, intention) = vm.confirm_lines();
        assert_eq!(title, "Lock until 11:00 AM?");
        assert_eq!(words, "Coding · 1 hour");
        assert_eq!(intention, "Write the report");
        vm.confirm();
        let sent = vm.sent_changes();
        let Some(Change::AddSchedule { schedule }) = sent.last() else {
            panic!("an intention rides a schedule, got {sent:?}");
        };
        assert_eq!(schedule.intention.as_deref(), Some("Write the report"));
        assert_eq!(schedule.start, now);
        assert!(vm.intention.is_empty(), "the next block gets its own line");
        vm.refresh();
        let st = vm.status.clone().unwrap();
        let h = hero(&st).expect("the block holds");
        assert_eq!(h.intention, "Write the report");
        assert_eq!(h.end, Some(now + 60 * MIN_MS));
        assert_eq!(notice_tail(&st), " · 1 h left · Write the report");
        // A line longer than the cap is cut.
        vm.set_intention("x".repeat(200));
        assert_eq!(vm.intention.chars().count(), crate::vm::INTENTION_MAX);
        // An old saved schedule has no intention field and still reads; a schedule with
        // none writes no field, so the saved state of old blocks does not change.
        let mut v = serde_json::to_value(sched("a", "l1", 1, 1)).unwrap();
        assert!(v.get("intention").is_none(), "no field when none: {v}");
        v.as_object_mut().unwrap().remove("intention");
        let old: Schedule = serde_json::from_value(v).unwrap();
        assert_eq!(old.intention, None);
    }

    #[test]
    fn focus_again_repeats_the_last_block_after_the_confirm() {
        let now = ist::from_ist(2026, 11, 21, 15, 0);
        let mut st = state(ListKind::Block);
        let mut second = st.lists[0].clone();
        second.id = "l2".into();
        second.name = "Games".into();
        st.lists.push(second);
        let mut last = sched("now-1", "l2", now - 3 * 60 * MIN_MS, 90);
        last.breaks = Some(Breaks {
            work_min: 25,
            break_min: 5,
        });
        last.intention = Some("Thesis".into());
        let mut test = sched("test-1", "l1", now - 10 * MIN_MS, 5);
        test.test_mode = true;
        st.schedules = vec![sched("now-0", "l1", now - DAY_MS, 30), last, test];
        let mut vm = vm_at(st, now);
        assert!(vm.can_focus_again(), "nothing real holds now");
        assert_eq!(vm.focus_again_words(), "Games · 1 h 30 min · Pomodoro 25/5");
        vm.focus_again();
        assert!(vm.confirm_needed(), "Focus again still asks first (R19)");
        assert!(
            vm.sent_changes().is_empty(),
            "nothing is sent before the confirm"
        );
        vm.confirm();
        let sent = vm.sent_changes();
        let Some(Change::AddSchedule { schedule }) = sent.last() else {
            panic!("the repeat is a schedule with breaks, got {sent:?}");
        };
        assert_eq!(schedule.list_id, "l2");
        assert_eq!(
            schedule.end,
            EndRule::At {
                end: now + 90 * MIN_MS
            }
        );
        assert_eq!(
            schedule.breaks.map(|b| (b.work_min, b.break_min)),
            Some((25, 5))
        );
        assert_eq!(schedule.intention.as_deref(), Some("Thesis"));
        // While that block holds, Status does not offer it again.
        vm.refresh();
        assert!(!vm.can_focus_again());
        // With no block yet there is nothing to repeat, and nothing waits.
        let mut empty = vm_at(state(ListKind::Block), now);
        empty.focus_again();
        assert!(!empty.confirm_needed());
        assert!(empty.message.is_some());
    }

    #[test]
    fn focus_stats_count_held_time_without_breaks() {
        // Sat 21 Nov 2026, 15:00 IST; the week started Mon 16 Nov.
        let now = ist::from_ist(2026, 11, 21, 15, 0);
        let mut st = state(ListKind::Block);
        // Today: 60 min done, then 50 min of a Pomodoro 25/5 block that runs now (30 min
        // in: 25 of work, then a break).
        let mut pomo = sched("p", "l1", now - 30 * MIN_MS, 60);
        pomo.breaks = Some(Breaks {
            work_min: 25,
            break_min: 5,
        });
        // Earlier this week: 2 hours. Last week: 5 hours (not counted). A cancelled test and
        // a future block do not count.
        let mut test = sched("t", "l1", now - 3 * 60 * MIN_MS, 10);
        test.test_mode = true;
        test.cancelled = true;
        st.schedules = vec![
            sched("a", "l1", ist::from_ist(2026, 11, 21, 9, 0), 60),
            pomo,
            sched("b", "l1", ist::from_ist(2026, 11, 18, 9, 0), 120),
            sched("c", "l1", ist::from_ist(2026, 11, 12, 9, 0), 300),
            test,
            sched("f", "l1", now + 60 * MIN_MS, 60),
        ];
        let s = focus_stats(&st, &[], now);
        assert_eq!(s.today_ms, 85 * MIN_MS);
        assert_eq!(s.week_ms, 205 * MIN_MS);
        assert_eq!(s.done_week, 2, "the two blocks that ended this week");
        assert_eq!(focus_words(s.today_ms), "1 h 25 min");
        assert_eq!(focus_words(0), "0 min");
        assert_eq!(focus_words(120 * MIN_MS), "2 h");
        // Spent allowance is free time: it leaves the count.
        st.schedules[0].allowance_min = Some(15);
        st.allowance_use = vec![AllowanceUse {
            schedule_id: "a".into(),
            occurrence_start: ist::from_ist(2026, 11, 21, 9, 0),
            used_ms: (10 * MIN_MS) as u64,
            running_since: None,
        }];
        assert_eq!(focus_stats(&st, &[], now).today_ms, 75 * MIN_MS);
    }

    #[test]
    fn focus_status_hero_countdown_and_break_words() {
        let now = ist::from_ist(2026, 11, 21, 15, 0);
        assert_eq!(countdown(42 * MIN_MS + 18_000), "42:18");
        assert_eq!(countdown(102 * MIN_MS + 5_000), "1:42:05");
        assert_eq!(countdown(6 * MIN_MS), "6:00");
        assert_eq!(countdown(-5), "0:00");
        assert_eq!(until_words(now + 40 * MIN_MS, now, false), "until 3:40 PM");
        assert_eq!(until_words(now + 40 * MIN_MS, now, true), "until 15:40");
        assert_eq!(
            until_words(ist::from_ist(2026, 11, 22, 9, 0), now, false),
            "until Tomorrow 9:00 AM"
        );
        let mut s = sched("p", "l1", now - 10 * MIN_MS, 120);
        s.breaks = Some(Breaks {
            work_min: 25,
            break_min: 5,
        });
        assert_eq!(phase_words(&s, now), "Next break in 15 min");
        s.start = now - 27 * MIN_MS;
        assert_eq!(phase_words(&s, now), "Break: back to work in 3 min");
        // A real block leads a test block.
        let mut st = state(ListKind::Block);
        let mut test = sched("t", "l1", now - MIN_MS, 9);
        test.test_mode = true;
        st.schedules = vec![test, sched("r", "l1", now - MIN_MS, 5)];
        let status = Status {
            state: st,
            trusted_now: Some(now),
            locked: true,
            enforcing_ids: vec!["t".into(), "r".into()],
            in_break_ids: Vec::new(),
            time_ok: true,
            tampered: false,
            allowance: Vec::new(),
            recent_blocked: Vec::new(),
        };
        assert_eq!(hero(&status).map(|h| h.id), Some("r".to_string()));
    }

    #[test]
    fn focus_start_summary_names_what_else_closes() {
        let now = ist::from_ist(2026, 11, 21, 15, 0);
        let mut vm = vm_at(state(ListKind::Block), now);
        vm.set_preset(100);
        assert_eq!(vm.start_end_big(), "4:40 PM");
        assert_eq!(vm.start_end_caption(), "Today · 1 h 40 min");
        assert_eq!(vm.start_list_line(), "Coding · Block list");
        // Settings::default() decides the defaults; turn both locks on to name them all.
        let mut set = vm.state.settings.clone();
        set.block_settings = true;
        set.block_task_manager = true;
        vm.save_settings(set);
        assert_eq!(
            vm.also_blocked_line(),
            "Also blocked: Chrome, Settings, Task Manager."
        );
        let found = |name: &str, file: &str| FoundApp {
            name: name.into(),
            path: format!("C:\\apps\\{file}"),
            icon: None,
        };
        vm.running_apps = vec![
            found("Visual Studio Code", "code.exe"),
            found("Spotify", "Spotify.exe"),
            found("Google Chrome", "chrome.exe"),
            found("Lockdown", "lockdown.exe"),
        ];
        assert_eq!(vm.will_close(), vec!["Visual Studio Code", "Google Chrome"]);
        // An allow list closes every other open app, and says so first.
        let mut vm = vm_at(state(ListKind::Allow), now);
        vm.running_apps = vec![
            found("Visual Studio Code", "code.exe"),
            found("Spotify", "Spotify.exe"),
            found("Discord", "Discord.exe"),
        ];
        assert_eq!(vm.also_blocked_line(), "Every other app closes.");
        assert_eq!(
            vm.will_close_line(),
            "Open now and will close: Spotify, Discord. Save your work first."
        );
        // The essential Windows tools and Settings (switch off) stay open, so they are not
        // named (R1 addendum, R11).
        vm.state.settings.block_settings = false;
        vm.running_apps = vec![
            found("Spotify", "Spotify.exe"),
            FoundApp {
                name: "Terminal".into(),
                path: r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.25.3131.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe".into(),
                icon: None,
            },
            FoundApp {
                name: "Command Prompt".into(),
                path: r"C:\Windows\System32\cmd.exe".into(),
                icon: None,
            },
            FoundApp {
                name: "Settings".into(),
                path: r"C:\Windows\ImmersiveControlPanel\SystemSettings.exe".into(),
                icon: None,
            },
        ];
        assert_eq!(
            vm.will_close_on(Os::Windows, DEFAULT_WINDOWS_DIR),
            vec!["Spotify"]
        );
    }

    #[test]
    fn focus_quick_end_times_and_pickers() {
        let now = ist::from_ist(2026, 11, 21, 14, 0);
        let mut vm = vm_at(state(ListKind::Block), now);
        let chips: Vec<String> = vm.end_chips().into_iter().map(|c| c.0).collect();
        assert_eq!(
            chips,
            vec!["5 PM", "9 PM", "Tomorrow 9 AM"],
            "12 PM is past"
        );
        vm.pick_end_chip(2);
        assert_eq!(vm.start_end_kind, 1);
        assert_eq!(
            (vm.start_end_date.as_str(), vm.start_end_time.as_str()),
            ("2026-11-22", "09:00")
        );
        assert_eq!(vm.end_chip_picked(), Some(2));
        assert_eq!(vm.start_end_big(), "9:00 AM");
        // The pickers write the fields in the same shape the save reads (R7, R13).
        vm.pick_date("start-end", 2026, 11, 23);
        vm.pick_time("start-end", 18, 5);
        assert_eq!(vm.start_end_date, "2026-11-23");
        assert_eq!(vm.start_end_time, "18:05");
        assert_eq!(vm.end_chip_picked(), None);
        vm.pick_date("repeat-until", 2026, 12, 31);
        assert_eq!(vm.repeat_until, "2026-12-31");
        vm.pick_time("sched-start", 7, 30);
        assert_eq!(vm.sched_time, "07:30");
        assert_eq!(date_button_words("2026-11-21", now), "Today");
        assert_eq!(date_button_words("2026-11-26", now), "Thu 26 Nov");
        assert_eq!(time_button_words("18:05", false), "6:05 PM");
        assert_eq!(time_button_words("18:05", true), "18:05");
        assert_eq!(hour_words(12, false), "12 PM");
        assert_eq!(hour_words(0, false), "12 AM");
        assert_eq!(hour_words(21, true), "21:00");
    }

    #[test]
    fn focus_recently_blocked_names_the_reason() {
        let now = ist::from_ist(2026, 11, 21, 15, 0);
        let mut st = state(ListKind::Allow);
        st.lists.push(AppList {
            id: "l2".into(),
            name: "Games".into(),
            kind: ListKind::Block,
            apps: vec![entry("steam.exe")],
        });
        st.schedules = vec![
            sched("a", "l1", now - 10 * MIN_MS, 60),
            sched("b", "l2", now - 10 * MIN_MS, 60),
        ];
        let row = |name: &str, path: &str| BlockedApp {
            name: name.into(),
            path: path.into(),
            at: now - MIN_MS,
        };
        assert_eq!(
            blocked_reason(&st, &row("steam.exe", "D:\\Steam\\steam.exe")),
            "On Games"
        );
        assert_eq!(
            blocked_reason(&st, &row("Spotify.exe", "C:\\apps\\Spotify.exe")),
            "Not on Coding"
        );
        assert_eq!(
            blocked_reason(
                &st,
                &row(
                    "SystemSettings.exe",
                    "C:\\Windows\\ImmersiveControlPanel\\SystemSettings.exe"
                )
            ),
            "Settings lock"
        );
        assert_eq!(
            blocked_reason(&st, &row("chrome.exe", "C:\\x\\chrome.exe")),
            "Chrome"
        );
        assert!(is_system_noise(
            "RuntimeBroker.exe",
            "C:\\Windows\\System32\\RuntimeBroker.exe"
        ));
        assert!(!is_system_noise(
            "Taskmgr.exe",
            "C:\\Windows\\System32\\Taskmgr.exe"
        ));
        assert!(!is_system_noise("steam.exe", "D:\\Steam\\steam.exe"));
        // The view-model rows: one per app, the reason, no Windows helper.
        let mut vm = vm_at(st, now);
        vm.backend_fake().blocked = vec![
            row(
                "RuntimeBroker.exe",
                "C:\\Windows\\System32\\RuntimeBroker.exe",
            ),
            row("steam.exe", "D:\\Steam\\steam.exe"),
            row("steam.exe", "D:\\Steam\\steam.exe"),
        ];
        vm.refresh();
        let rows = vm.blocked_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].1.as_str()),
            ("Steam", "On Games")
        );
    }

    #[test]
    fn focus_blocked_card_and_tray_words() {
        let now = ist::from_ist(2026, 11, 21, 15, 0);
        let mut st = state(ListKind::Block);
        let mut s = sched("a", "l1", now - 10 * MIN_MS, 32);
        s.intention = Some("Write the report".into());
        st.schedules = vec![s];
        let mut vm = vm_at(st, now);
        vm.poll();
        assert_eq!(vm.tray_tooltip(), "Lockdown · Coding · 22 min left");
        vm.backend_fake().blocked = vec![BlockedApp {
            name: "chrome.exe".into(),
            path: "C:\\x\\chrome.exe".into(),
            at: now,
        }];
        vm.poll();
        assert_eq!(
            vm.cards,
            vec![CardNote {
                title: "Chrome blocked".into(),
                detail: "22 min left · Write the report".into(),
                path: "C:\\x\\chrome.exe".into(),
            }]
        );
        // The same row on the next poll is not new: no second card.
        vm.cards.clear();
        vm.poll();
        assert!(vm.cards.is_empty());
        // The notice reads the same way.
        assert!(
            vm.notice_rows()
                .iter()
                .any(|(t, _)| t == "Chrome blocked · 22 min left · Write the report"),
            "got {:?}",
            vm.notice_rows()
        );
        // The switch off: no card (R14 keeps the block).
        let mut set = vm.state.settings.clone();
        set.notify_app_blocked = false;
        vm.save_settings(set);
        vm.poll();
        vm.backend_fake().blocked.push(BlockedApp {
            name: "steam.exe".into(),
            path: "C:\\s\\steam.exe".into(),
            at: now + 1,
        });
        vm.poll();
        assert!(vm.cards.is_empty());
    }
}
