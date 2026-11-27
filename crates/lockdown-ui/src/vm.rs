//! lock calls. It keeps `model::State`, mirrors the live `ipc::Status` and the recent apps, and
//! turns the user's actions into `ipc::Request` values for the backend. It decides nothing about
//! blocking: the backend does (the fake applies with no lock rules; the service judges).
//!
//! R19: a save that cannot be undone does not go out before the confirm action. Cancel drops it
//! and sends nothing. The dialog text is the exact task text.
//!
//! The times go through the core's `ist` (R13, R46): `format_ist` shows an instant in IST and
//! `from_ist` turns a wall time into an instant. Both are plain functions, called as they are;
//! the result of an IST time lands in `EndRule::At`.

use lockdown_core::{
    ipc::{Request, Response, Status},
    ist,
    lock::Change,
    model::{
        AppEntry, AppList, Breaks, EndRule, ListKind, Millis, Repeat, Schedule, Settings, State,
        SELF_CHECK_ID_PREFIX,
    },
    schedule,
};

use crate::backend::{Backend, FakeBackend};
use crate::installed::FoundApp;
use crate::notices::notices;

/// One IST day in milliseconds.
const DAY_MS: Millis = 86_400_000;

/// The exact dialog text of every save that cannot be undone (R19).
pub const CONFIRM_TEXT: &str = "This cannot be undone.";

/// The refusal of an end at or before the start (issue 8 of the ui-lists review): it shows
/// at once, before the confirm (R19), in the words of the core's own rule
/// (schedule.rs: "the end is not after the start").
pub const END_NOT_AFTER_START: &str = "The end is not after the start. Pick a later end time.";

/// The standing text while the pipe is down (R37): the window shows it until a retry answers.
pub const SERVICE_DOWN_TEXT: &str = "The Lockdown service is not running.";

/// The tampered banner (R35): the stored state failed its checks.
pub const TAMPERED_TEXT: &str = "The saved state was changed outside Lockdown. Only stricter changes are allowed until every block ends.";

/// The locked banner (R22): what is locked now.
pub const LOCKED_TEXT: &str =
    "Locked now: turn protection off, and edits that loosen an active list. You can never quit or uninstall Lockdown.";

/// The v1 list file format: `{"format":"lockdown-list/1","list":AppList}` (R5, R6).
pub const LIST_FORMAT: &str = "lockdown-list/1";

/// The tabs in order, with their titles (R42).
pub const TABS: [(Tab, &str); 7] = [
    (Tab::Settings, "Settings"),
    (Tab::Lists, "Lists"),
    (Tab::Duration, "Duration"),
    (Tab::Breaks, "Breaks"),
    (Tab::Start, "Start"),
    (Tab::Schedules, "Schedules"),
    (Tab::Status, "Now"),
];

/// One line of the Status tab's notices (R14): its words, when it last came, and how many
/// times in a row it came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub at: Millis,
    pub text: String,
    pub count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Settings,
    Lists,
    Duration,
    Breaks,
    Start,
    Schedules,
    Status,
}

impl Tab {
    pub fn from_index(i: i32) -> Tab {
        TABS[i.clamp(0, 6) as usize].0
    }
}

/// "1 free minute" or "N free minutes".
fn free_minutes(m: u32) -> String {
    if m == 1 {
        "1 free minute".to_string()
    } else {
        format!("{m} free minutes")
    }
}

/// The tab titles in order (R42). The window holds them in its TabWidget; the test reads
/// them here.
#[cfg(test)]
pub fn tab_titles() -> [&'static str; 7] {
    TABS.map(|t| t.1)
}

/// The tab the window opens on (R42 addendum, owner, 23 Nov 2026): Now, the block that holds
/// and the blocks to come. With no list yet, New block (it shows the first list's form).
pub fn initial_tab(state: &State) -> Tab {
    if state.lists.is_empty() {
        Tab::Start
    } else {
        Tab::Status
    }
}

/// Minutes: a whole count from 1 to 120.
fn parse_minutes(s: &str) -> Option<u32> {
    let m = s.trim().parse().ok()?;
    ((1..=120).contains(&m)).then_some(m)
}

fn now_millis() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as Millis)
        .unwrap_or(0)
}

/// A count for the Schedules form's "Lasts" fields (issue 1 of UX round 2): a whole number
/// from 0 to `max`. The minutes may roll past 59: `1 h 90 min` lasts 150 minutes.
fn parse_lasts(s: &str, max: i64) -> Option<i64> {
    let v = s.trim().parse::<i64>().ok()?;
    ((0..=max).contains(&v)).then_some(v)
}

/// The Start tab's "Lasts" total (issue 1 of UX round 3): the hours and minutes fields give
/// the minutes a `StartNow` runs, the same caps the new-schedule form's Lasts fields have,
/// and at least one minute in all.
fn parse_start_lasts(h: &str, m: &str) -> Option<u32> {
    let hh = parse_lasts(h, 2_000)?;
    let mm = parse_lasts(m, 1_439)?;
    let total = hh.checked_mul(60)?.checked_add(mm)?;
    u32::try_from(total)
        .ok()
        .filter(|t| (1..=525_600).contains(t))
}

/// `YYYY-MM-DD`.
fn parse_date(s: &str) -> Option<(i32, u32, u32)> {
    let (y, rest) = s.trim().split_once('-')?;
    let (mo, d) = rest.split_once('-')?;
    let (y, mo, d) = (
        y.trim().parse().ok()?,
        mo.trim().parse().ok()?,
        d.trim().parse().ok()?,
    );
    ((1..=12).contains(&mo) && (1..=31).contains(&d)).then_some((y, mo, d))
}

/// `HH:MM`.
fn parse_time(s: &str) -> Option<(u32, u32)> {
    let (h, mi) = s.trim().split_once(':')?;
    let (h, mi) = (h.trim().parse().ok()?, mi.trim().parse().ok()?);
    (h < 24 && mi < 60).then_some((h, mi))
}

/// The default last date of a repeat (R46): four weeks from today, as an IST date.
fn default_repeat_until(now: Millis) -> String {
    let (y, mo, d, _, _) = ist::ist_parts(now + 28 * DAY_MS);
    format!("{y:04}-{mo:02}-{d:02}")
}

/// The weekday names of an IST day (R13, R46): 0 = Monday.
const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// The month names of an IST date (R13).
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The IST day number (days since the epoch, in IST days) of an instant.
fn ist_day(t: Millis) -> i64 {
    (t + lockdown_core::IST_OFFSET_MS).div_euclid(DAY_MS)
}

/// The friendly date of an instant (issue 3 of UX round 2): `Today`, `Tomorrow`, else
/// `Thu 19 Nov`, with the year only when it is not the current year: `Thu 19 Nov 2027`.
/// The parts come from lockdown_core::ist (R13); the days count on IST days.
pub fn friendly_date(t: Millis, now: Millis) -> String {
    let (ty, tmo, td, twd, _) = ist::ist_parts(t);
    let days = ist_day(t) - ist_day(now);
    if days == 0 {
        return "Today".to_string();
    }
    if days == 1 {
        return "Tomorrow".to_string();
    }
    let year = if ty == ist::ist_parts(now).0 {
        String::new()
    } else {
        format!(" {ty}")
    };
    format!(
        "{} {td} {}{year}",
        WEEKDAYS[twd as usize],
        MONTHS[(tmo - 1) as usize]
    )
}

/// One friendly instant (issue 3 of UX round 2): `Today 4:58 PM`, `Tomorrow 9:00 AM`,
/// `Thu 19 Nov, 4:58 PM`; the year joins the date only when it is not the current year.
/// The 24-hour clock keeps the same shape: `Today 16:58` (R13). The only place that turns
/// an instant into date words for the whole window.
pub fn friendly(t: Millis, now: Millis, use_24h: bool) -> String {
    let date = friendly_date(t, now);
    let sep = if date == "Today" || date == "Tomorrow" {
        " "
    } else {
        ", "
    };
    format!("{date}{sep}{}", crate::backend::ist_clock_words(t, use_24h))
}

/// The allowance minutes of a Breaks choice: Allowance picked and a count of 1 to 1440.
fn allowance_of(mode: usize, text: &str) -> Option<u32> {
    if mode != 2 {
        return None;
    }
    let m = text.trim().parse::<u32>().ok()?;
    (1..=1440).contains(&m).then_some(m)
}

/// The breaks part of a summary line: the Pomodoro span, the allowance with its cap for a
/// block of `block_min` minutes, or none.
fn breaks_line_of(
    mode: usize,
    work: &str,
    brk: &str,
    allow: &str,
    block_min: Option<u64>,
) -> String {
    match mode {
        1 => breaks_words(work, brk),
        2 => match (
            allowance_of(mode, allow),
            block_min.map(schedule::max_allowance_min),
        ) {
            (Some(m), Some(max)) if m > max => format!(
                " Allowance: {} is too much. This block allows at most {} (1 free to 3 locked).",
                free_minutes(m),
                free_minutes(max)
            ),
            (Some(m), _) => format!(
                " Allowance: {} to use in pieces, from the Now page.",
                free_minutes(m)
            ),
            (None, _) => " Allowance: give the free minutes.".to_string(),
        },
        _ => " Breaks: none.".to_string(),
    }
}

/// The refusal when an allowance is more than the block allows (owner, 23 Nov 2026: 1 free
/// minute to 3 locked, so a 4-hour block allows at most 60). `None` when it fits.
fn allowance_over_cap(allowance: Option<u32>, end: &EndRule, start: Millis) -> Option<String> {
    let a = allowance?;
    let EndRule::At { end } = end else {
        return None;
    };
    let block = (end.saturating_sub(start).max(0) / 60_000) as u64;
    let max = schedule::max_allowance_min(block);
    (a > max).then(|| {
        format!(
            "This block lasts {}, so it allows at most {} free minutes (1 free to 3 locked).",
            length_words(block.min(u64::from(u32::MAX)) as u32),
            max
        )
    })
}

/// The line with its first letter in lower case: "Every other app closes." becomes
/// "every other app closes.".
fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => String::new(),
    }
}

/// The breaks words shared by both summary lines (R9): the span, or none.
fn breaks_words(work: &str, brk: &str) -> String {
    match (parse_minutes(work), parse_minutes(brk)) {
        (Some(w), Some(b)) if b < w => format!(" Breaks: {b} minutes after every {w}."),
        _ => " Breaks: none.".to_string(),
    }
}

/// The view-model the window reads. The backend stays private: a save request is not sent
/// outside the confirm flow (R19).
pub struct AppVM {
    backend: Box<dyn Backend>,
    pub tab: Tab,
    pub state: State,
    pub status: Option<Status>,
    pub recent: Vec<AppEntry>,
    /// The row picked in the recent-apps ComboBox (issue 6 of UX round 2); 0 before a pick.
    pub recent_index: usize,
    pub list_index: usize,
    pub start_index: usize,
    /// The list picker of the Schedules form (issue 5): its own field, so it does not follow
    /// the Lists tab's pick.
    pub schedule_list_index: usize,
    /// The start date (YYYY-MM-DD) and time (HH:MM, IST) of the next schedule (issue 5).
    pub sched_date: String,
    pub sched_time: String,
    pub new_list_kind: usize,
    /// The end rule of the next block: `true` = Timer at a date and time (IST), else Until restart.
    /// The end of the Schedules form's own schedule (issue 1 of UX round 2): 0 = Lasts
    /// (hours and minutes from the start), 1 = Ends at (an IST date and time), 2 = Until
    /// restart. No field of the Duration tab feeds a schedule.
    pub sched_end_kind: usize,
    /// The "Lasts" fields: hours and minutes counted from the schedule's start.
    pub sched_lasts_h: String,
    pub sched_lasts_m: String,
    /// The "Ends at" fields: an IST date (YYYY-MM-DD) and time (HH:MM).
    pub sched_end_date: String,
    pub sched_end_time: String,
    pub work_min: String,
    pub break_min: String,
    /// The Breaks tab's choice (Micromanager parity): 0 = no breaks, 1 = Pomodoro (the work
    /// and break minutes), 2 = Allowance (free minutes to spend in pieces, `allowance_min`).
    pub break_mode: usize,
    pub allowance_min: String,
    /// The Schedules form's own breaks (owner, 23 Nov 2026): the same three choices as
    /// New block (0 none, 1 Pomodoro, 2 Allowance), set where the schedule is made.
    pub sched_break_mode: usize,
    pub sched_work_min: String,
    pub sched_break_min: String,
    pub sched_allowance_min: String,
    /// The Ends row of the Start tab (issue 1 of UX round 3), the same three choices the
    /// new-schedule form has: 0 = Lasts (hours and minutes from now, sent as
    /// `Change::StartNow { minutes }`), 1 = Ends at (an IST date and time), 2 = Until
    /// restart. Kinds 1 and 2 send `Change::AddSchedule` that starts at the trusted now.
    pub start_end_kind: usize,
    /// The "Lasts" fields of the Start tab: hours and minutes counted from now.
    pub start_lasts_h: String,
    pub start_lasts_m: String,
    /// The "Ends at" fields of the Start tab: an IST date (YYYY-MM-DD) and time (HH:MM).
    pub start_end_date: String,
    pub start_end_time: String,
    /// The repeat picker of the Schedules tab (R46): 0 no repeat, 1 daily, 2 weekdays.
    pub repeat_kind: usize,
    /// The seven weekdays of the repeat, Monday first (R46).
    pub repeat_days: [bool; 7],
    /// The last date of the repeat as YYYY-MM-DD (R46). The default is 4 weeks from today.
    pub repeat_until: String,
    /// The notice lines of this session (R14), oldest first; the Status tab shows them.
    pub notice_lines: Vec<Notice>,
    /// True when the last backend call failed (R37): the window keeps working and shows it.
    pub service_down: bool,
    /// The apps of the enforcing allow lists (R32): label and entry, in status order.
    pub enforcing_apps: Vec<(String, AppEntry)>,
    pub message: Option<String>,
    /// True when this process shows the OS notifications (notices::claim_os_notices).
    pub os_notices: bool,
    /// The apps installed on this computer, for the Add apps picker; `None` while the scan
    /// still runs.
    pub installed: Option<Vec<FoundApp>>,
    /// The Add apps picker: open or not, its search text, and the ticked program files.
    pub picker_open: bool,
    pub picker_query: String,
    pub picker_ticked: Vec<String>,
    /// The one line "What will you do?" of the next block, at most `INTENTION_MAX` chars.
    pub intention: String,
    /// The apps that show a window now (installed::running_now), so the Start summary and
    /// the confirm can name what will close. The window fills it; the tests set it.
    pub running_apps: Vec<FoundApp>,
    /// The blocked-app cards of the last polls, oldest first: the background process shows
    /// each one as a small card and drains the list.
    pub cards: Vec<crate::focus::CardNote>,
    pending: Option<Request>,
    /// The service's window health for the Health section: reports on, age of the last.
    pub health: Option<(bool, Option<i64>)>,
    /// The last Health check's result, and how many checks ran (the window's button waits
    /// for this number to change).
    pub check: Option<crate::selfcheck::CheckResult>,
    pub check_count: u32,
}

/// The longest intention the window keeps, in characters.
pub const INTENTION_MAX: usize = 80;

/// One row of the Add apps picker: the app, whether it is ticked, and whether the chosen
/// list already holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PickRow {
    pub name: String,
    pub path: String,
    pub icon: Option<std::sync::Arc<crate::icons::Icon>>,
    pub ticked: bool,
    pub on_list: bool,
}

impl AppVM {
    /// The choices the newest block used: its list on Start and Lists, and the newest real
    /// block's kind of breaks and their minutes. The window calls this after its first status read, since the
    /// state it opens with is empty until then.
    pub fn follow_last_block(&mut self) {
        let Some(last) = self.state.schedules.last() else {
            return;
        };
        if let Some(i) = self.state.lists.iter().position(|l| l.id == last.list_id) {
            self.start_index = i;
            self.list_index = i;
        }
        // A test block has no breaks of its own: the choice follows the newest real block.
        let Some(last) = self.state.schedules.iter().rev().find(|s| !s.test_mode) else {
            return;
        };
        if let Some(b) = last.breaks {
            self.break_mode = 1;
            self.work_min = b.work_min.to_string();
            self.break_min = b.break_min.to_string();
        } else if let Some(m) = last.allowance_min {
            self.break_mode = 2;
            self.allowance_min = m.to_string();
        } else {
            self.break_mode = 0;
        }
    }

    /// The bar picks a pane from the index (R42).
    pub fn open_tab(&mut self, i: i32) {
        self.tab = Tab::from_index(i);
        // The Schedules form fills its start with the current IST moment once (issue 5), so
        // the user edits from the present, not from an empty box.
        if self.tab == Tab::Schedules && self.sched_date.is_empty() {
            let (y, mo, d, _, tod) = ist::ist_parts(now_millis());
            self.sched_date = format!("{y:04}-{mo:02}-{d:02}");
            self.sched_time = format!("{:02}:{:02}", tod / 3_600_000, (tod % 3_600_000) / 60_000);
        }
    }

    pub fn new(mut backend: Box<dyn Backend>, state: State) -> Self {
        // The fake mirrors the state it is opened with, so a refresh after a save reads the
        // same lists back (R3); the pipe leaves the state to the service.
        if let Some(fake) = backend.as_any_mut().downcast_mut::<FakeBackend>() {
            fake.state = state.clone();
        }
        let tab = initial_tab(&state);
        let (work_min, break_min) = state.schedules.last().and_then(|s| s.breaks).map_or_else(
            || ("25".to_string(), "5".to_string()),
            |b| (b.work_min.to_string(), b.break_min.to_string()),
        );
        // The Breaks tab opens on the kind the last schedule used, else on No breaks.
        let last = state.schedules.last();
        let break_mode = match last {
            Some(s) if s.breaks.is_some() => 1,
            Some(s) if s.allowance_min.is_some() => 2,
            _ => 0,
        };
        let allowance_min = last
            .and_then(|s| s.allowance_min)
            .map_or_else(|| "15".to_string(), |m| m.to_string());
        // Start opens on the list the newest block used, else on the first list.
        let start_index = state
            .schedules
            .iter()
            .rev()
            .find_map(|s| state.lists.iter().position(|l| l.id == s.list_id))
            .unwrap_or(0);
        let now = now_millis();
        let (y, mo, d, _, tod) = ist::ist_parts(now);
        // The "Ends at" fields open 90 minutes after the start's now, so a quick schedule
        // saves from the fields as they are.
        let (ey, emo, ed, _, etod) = ist::ist_parts(now + 90 * 60_000);
        AppVM {
            backend,
            tab,
            state,
            status: None,
            recent: Vec::new(),
            recent_index: 0,
            list_index: start_index,
            start_index,
            schedule_list_index: 0,
            sched_date: format!("{y:04}-{mo:02}-{d:02}"),
            sched_time: format!("{:02}:{:02}", tod / 3_600_000, (tod % 3_600_000) / 60_000),
            sched_end_kind: 0,
            sched_lasts_h: "4".to_string(),
            sched_lasts_m: "0".to_string(),
            sched_end_date: format!("{ey:04}-{emo:02}-{ed:02}"),
            sched_end_time: format!("{:02}:{:02}", etod / 3_600_000, (etod % 3_600_000) / 60_000),
            // The one list is an allow list (owner, 24 Nov 2026).
            new_list_kind: 0,
            sched_break_mode: break_mode,
            sched_work_min: work_min.clone(),
            sched_break_min: break_min.clone(),
            sched_allowance_min: allowance_min.clone(),
            work_min,
            break_min,
            break_mode,
            allowance_min,
            start_end_kind: 0,
            start_lasts_h: "1".to_string(),
            start_lasts_m: "0".to_string(),
            start_end_date: format!("{ey:04}-{emo:02}-{ed:02}"),
            start_end_time: format!("{:02}:{:02}", etod / 3_600_000, (etod % 3_600_000) / 60_000),
            repeat_kind: 0,
            repeat_days: [true, true, true, true, true, false, false],
            repeat_until: default_repeat_until(now_millis()),
            notice_lines: Vec::new(),
            service_down: false,
            enforcing_apps: Vec::new(),
            message: None,
            os_notices: false,
            installed: None,
            picker_open: false,
            picker_query: String::new(),
            picker_ticked: Vec::new(),
            intention: String::new(),
            running_apps: Vec::new(),
            cards: Vec::new(),
            pending: None,
            health: None,
            check: None,
            check_count: 0,
        }
    }

    pub fn selected_list(&self) -> Option<&AppList> {
        self.state.lists.get(self.list_index)
    }

    // ---- the confirm dialog (R19) ----

    fn save(&mut self, change: Change) {
        if matches!(
            change,
            Change::StartNow { .. } | Change::AddSchedule { .. } | Change::TightenSchedule { .. }
        ) {
            self.pending = Some(Request::Change { change });
        } else {
            self.send(Request::Change { change });
        }
    }

    /// The dialog text while a save waits; the window binds it as-is (R19).
    pub fn confirm_text(&self) -> Option<&'static str> {
        self.pending.is_some().then_some(CONFIRM_TEXT)
    }

    pub fn confirm_needed(&self) -> bool {
        self.pending.is_some()
    }

    /// The schedule a waiting Start would make, for the confirm dialog's summary: the
    /// `AddSchedule` itself, or a `StartNow` read as a plain schedule from `now`.
    pub fn pending_schedule(&self, now: Millis) -> Option<Schedule> {
        match self.pending.as_ref()? {
            Request::Change {
                change: Change::AddSchedule { schedule },
            } => Some(schedule.clone()),
            Request::Change {
                change:
                    Change::StartNow {
                        list_id,
                        minutes,
                        id,
                    },
            } => Some(Schedule {
                id: id.clone(),
                list_id: list_id.clone(),
                start: now,
                end: EndRule::At {
                    end: now + i64::from(*minutes) * 60_000,
                },
                repeat: None,
                breaks: None,
                test_mode: false,
                cancelled: false,
                allowance_min: None,
                intention: None,
            }),
            // R18 addendum: the block as it will be after the change, so the dialog says
            // the new end.
            Request::Change {
                change:
                    Change::TightenSchedule {
                        id,
                        start_now,
                        add_minutes,
                    },
            } => {
                let mut s = self.state.schedules.iter().find(|s| s.id == *id)?.clone();
                if *start_now && s.start > now {
                    s.start = now;
                }
                if let EndRule::At { end } = &mut s.end {
                    *end += i64::from(*add_minutes) * 60_000;
                }
                Some(s)
            }
            _ => None,
        }
    }

    /// The list the pending save touches (R19, R55): the new block's own list, or the list
    /// of the block being tightened — never the New block page's picked list (finding 2 of
    /// the Status hunt, 22 Nov 2026).
    fn pending_list_id(&self) -> Option<String> {
        match self.pending.as_ref()? {
            Request::Change { change } => match change {
                Change::AddSchedule { schedule } => Some(schedule.list_id.clone()),
                Change::StartNow { list_id, .. } => Some(list_id.clone()),
                Change::TightenSchedule { id, .. } => Some(
                    self.state
                        .schedules
                        .iter()
                        .find(|s| s.id == *id)?
                        .list_id
                        .clone(),
                ),
                _ => None,
            },
            _ => None,
        }
    }

    /// The also-blocked line of the confirm (R19, R55): the settings line of the list the
    /// pending change touches. A change on another schedule no longer quotes the New
    /// block page's picked list.
    pub fn confirm_also_line(&self) -> String {
        let Some(id) = self.pending_list_id() else {
            return String::new();
        };
        let Some(l) = self.state.lists.iter().find(|l| l.id == id) else {
            return String::new();
        };
        let line = self.also_blocked_of(l);
        if self.pending_starts_later() && !line.is_empty() {
            // A block that starts later closes nothing now: say when it acts.
            return format!("When it starts: {}", lower_first(&line));
        }
        line
    }

    /// True when the waiting save is a block that starts more than a minute from now.
    fn pending_starts_later(&self) -> bool {
        let now = self.clock_now();
        self.pending_schedule(now)
            .is_some_and(|s| crate::focus::starts_later(&s, now))
    }

    /// The will-close line of the confirm (R55): the open apps the pending change closes,
    /// from the same list. A running block that only ends later closes nothing new, so its
    /// confirm names no app.
    pub fn confirm_will_close_line(&self) -> String {
        if matches!(
            self.pending.as_ref(),
            Some(Request::Change {
                change: Change::TightenSchedule {
                    start_now: false,
                    ..
                }
            })
        ) {
            return String::new();
        }
        // A block that starts later (a schedule for tomorrow) closes nothing now, so the
        // confirm names no open app (owner's report, 23 Nov 2026).
        if self.pending_starts_later() {
            return String::new();
        }
        let Some(id) = self.pending_list_id() else {
            return String::new();
        };
        let Some(l) = self.state.lists.iter().find(|l| l.id == id) else {
            return String::new();
        };
        Self::close_line_of(self.will_close_of(l))
    }

    /// True while the window has not heard from the service yet and no call failed: the
    /// window says "Connecting" instead of empty pages.
    pub fn connecting(&self) -> bool {
        self.status.is_none() && !self.service_down
    }

    /// The one-line message goes away when the user dismisses it.
    pub fn dismiss_message(&mut self) {
        self.message = None;
    }

    /// The "What will you do?" line, cut to `INTENTION_MAX` characters.
    pub fn set_intention(&mut self, s: String) {
        self.intention = s.chars().take(INTENTION_MAX).collect();
    }

    /// The intention that rides the next block: the trimmed line, or none when empty.
    pub fn intention_now(&self) -> Option<String> {
        let t = self.intention.trim();
        (!t.is_empty()).then(|| t.to_string())
    }

    /// The user pressed Yes, lock it: the waiting save goes out now.
    /// A block that starts now opens the Status tab once the service takes it; a refusal
    /// shows its words like any other change.
    pub fn confirm(&mut self) {
        if let Some(req) = self.pending.take() {
            let starts_now = match &req {
                Request::Change {
                    change: Change::StartNow { .. },
                } => true,
                Request::Change {
                    change: Change::AddSchedule { schedule },
                } => schedule.id.starts_with("now-"),
                Request::Change {
                    change: Change::TightenSchedule { start_now, .. },
                } => *start_now,
                _ => false,
            };
            // One call only: the window polls right after (main.rs), so the tab fills at once.
            match self.call(req) {
                Some(Response::Error { message }) => self.message = Some(message),
                Some(_) if starts_now => {
                    self.tab = Tab::Status;
                    // The line belongs to the block that just started; the next one gets
                    // its own.
                    self.intention.clear();
                }
                _ => {}
            }
        }
    }

    /// The user pressed Cancel: the save is dropped and nothing is sent (R19).
    pub fn cancel(&mut self) {
        self.pending = None;
    }

    /// The changes the fake backend took, in order (tests only).
    #[cfg(test)]
    pub fn sent_changes(&mut self) -> Vec<Change> {
        self.backend_fake()
            .sent
            .iter()
            .filter_map(|r| match r {
                Request::Change { change } => Some(change.clone()),
                _ => None,
            })
            .collect()
    }

    /// The fake backend under the view-model (tests only).
    #[cfg(test)]
    pub fn backend_fake(&mut self) -> &mut FakeBackend {
        self.backend
            .as_any_mut()
            .downcast_mut::<FakeBackend>()
            .expect("the fake backend")
    }

    // ---- backend calls ----

    /// Pull the live status (R34) and mirror it. Shared by the save flow and the 2 s poll.
    fn fetch_status(&mut self) -> Option<Status> {
        match self.call(Request::GetStatus) {
            Some(Response::Status { status }) => {
                // The Health check's own list, block and test app never show (selfcheck).
                let mut status = *status;
                crate::selfcheck::hide(&mut status);
                self.health = match self.backend.call(Request::Health) {
                    Ok(Response::Health {
                        window_reports,
                        window_report_age_ms,
                    }) => Some((window_reports, window_report_age_ms)),
                    _ => None,
                };
                Some(status)
            }
            _ => None,
        }
    }

    /// The Health section's lines: the live ones, then the last check's result.
    pub fn health_rows(&self) -> Vec<(bool, String)> {
        let status = if self.service_down {
            None
        } else {
            self.status.as_ref()
        };
        crate::selfcheck::live_lines(status, self.health)
    }

    /// Run the Health check (about 2 to 10 s) and keep its result.
    pub fn run_check(&mut self) {
        let backend = &mut self.backend;
        let mut call = |req: Request| backend.call(req).map_err(|e| e.to_string());
        self.check = Some(crate::selfcheck::run(&mut call));
        self.check_count += 1;
        self.poll();
    }

    fn sync_status(&mut self) {
        if let Some(status) = &self.status {
            self.state = status.state.clone();
        }
        // The restart rows (R32): the apps of the enforcing allow lists.
        self.enforcing_apps.clear();
        let Some(st) = &self.status else { return };
        for id in &st.enforcing_ids {
            let Some(sc) = st.state.schedules.iter().find(|s| s.id == *id) else {
                continue;
            };
            let Some(list) = st.state.lists.iter().find(|l| l.id == sc.list_id) else {
                continue;
            };
            if list.kind != ListKind::Allow {
                continue;
            }
            for a in &list.apps {
                self.enforcing_apps
                    .push((format!("{} ({})", entry_label(a), list.name), a.clone()));
            }
        }
        if self.list_index >= self.state.lists.len() {
            self.list_index = self.state.lists.len().saturating_sub(1);
        }
        if self.start_index >= self.state.lists.len() {
            self.start_index = self.state.lists.len().saturating_sub(1);
        }
        // The Schedules form's own list pick follows the same rule when lists go away, so the
        // summary line and Save always name the same list (issue 5, finding 1 of the ui-lists
        // review): a stale past-the-end index clamps to the last list, never hides.
        if self.schedule_list_index >= self.state.lists.len() {
            self.schedule_list_index = self.state.lists.len().saturating_sub(1);
        }
    }

    fn call(&mut self, req: Request) -> Option<Response> {
        match self.backend.call(req) {
            Ok(res) => {
                self.service_down = false;
                Some(res)
            }
            Err(e) => {
                // R37: a down pipe is not a crash. The window keeps the last known state and
                // retries with the 2 s poll; the text of the banner comes from service_message.
                self.service_down = true;
                self.message = Some(format!("{e}"));
                None
            }
        }
    }

    /// The standing banner while the last call failed (R37), else nothing.
    pub fn service_message(&self) -> Option<&'static str> {
        self.service_down.then_some(SERVICE_DOWN_TEXT)
    }

    /// The tampered banner (R35) while the stored state failed its checks.
    pub fn tampered_banner(&self) -> Option<&'static str> {
        self.status
            .as_ref()
            .filter(|st| st.tampered)
            .map(|_| TAMPERED_TEXT)
    }

    /// The locked banner (R22) while a block is locked.
    pub fn locked_banner(&self) -> Option<&'static str> {
        self.status
            .as_ref()
            .filter(|st| st.locked)
            .map(|_| LOCKED_TEXT)
    }

    /// The time words (R35, R13, issue 2 of UX round 3): the trusted time is OK when its
    /// samples agree; the waiting text stays while it is not.
    pub fn time_words(&self) -> &'static str {
        match &self.status {
            Some(st) if st.time_ok => "Trusted time is OK",
            _ => "Waiting for trusted time",
        }
    }

    /// R32: start a frozen allowed app again, from one Status tab row. The reply shows in
    /// words: the refusal of the service stays plain text (R34, R32).
    pub fn restart_app(&mut self, i: usize) {
        let Some((_, entry)) = self.enforcing_apps.get(i).cloned() else {
            return;
        };
        match self.call(Request::RestartApp {
            entry: entry.clone(),
        }) {
            Some(Response::Ok) => self.message = Some(format!("Restarted {}", entry.name)),
            Some(Response::Error { message }) => self.message = Some(message),
            _ => {}
        }
    }

    /// Send one change; true when the service took it.
    fn send(&mut self, req: Request) -> bool {
        // R22, R28: a change the service refuses shows its error in words. The refresh under
        // it clears the one-line message, so the refusal goes on after the refresh.
        let (taken, refused) = match self.call(req) {
            Some(Response::Error { message }) => (false, Some(message)),
            Some(_) => (true, None),
            None => (false, None),
        };
        let down = self.message.clone().filter(|_| self.service_down);
        self.refresh();
        if let Some(m) = refused.or(down) {
            self.message = Some(m);
        }
        taken
    }

    /// Pull GetStatus (R34) and Recent (R3) and mirror them.
    pub fn refresh(&mut self) {
        self.status = None;
        self.message = None;
        self.status = self.fetch_status();
        self.sync_status();
        self.recent = match self.call(Request::Recent) {
            Some(Response::Recent { apps }) => apps,
            _ => Vec::new(),
        };
    }

    /// The 2 s poll (R14, R37): one GetStatus, the notice diff, and no wipe of the one-line
    /// message. A pipe error leaves the window alive; sync_status keeps the last known state.
    pub fn poll(&mut self) {
        let prev = self.status.clone();
        self.status = self.fetch_status();
        self.sync_status();
        let Some(next) = &self.status else {
            return;
        };
        let settings = next.state.settings.clone();
        if let Some(prev) = &prev {
            let cards = if settings.notify_app_blocked {
                crate::focus::new_cards(prev, next)
            } else {
                Vec::new()
            };
            for line in notices(prev, next, &settings) {
                self.push_notice(line);
            }
            self.cards.extend(cards);
            // Only the newest few wait: a relaunch loop must not stack cards.
            let extra = self.cards.len().saturating_sub(3);
            self.cards.drain(..extra);
        }
    }

    /// One notice line (R14): an OS notification and a line in the Status tab. The tab keeps
    /// the last lines, oldest first.
    pub fn push_notice(&mut self, line: String) {
        let at = now_millis();
        // The same line again (an app that keeps starting) counts up on its row; the OS shows
        // it again only after a quiet minute, so a relaunch loop is not a flood.
        if let Some(last) = self.notice_lines.last_mut() {
            if last.text == line {
                let quiet = at - last.at >= 60_000;
                last.count += 1;
                last.at = at;
                if self.os_notices && quiet {
                    crate::notices::show_os_notice(&line);
                }
                return;
            }
        }
        if self.os_notices {
            crate::notices::show_os_notice(&line);
        }
        self.notice_lines.push(Notice {
            at,
            text: line,
            count: 1,
        });
        if self.notice_lines.len() > 8 {
            self.notice_lines.remove(0);
        }
    }

    /// The Status tab's notice rows, newest first: the words (with the repeat count) and the
    /// clock time of the newest one.
    pub fn notice_rows(&self) -> Vec<(String, String)> {
        let use_24h = self.state.settings.use_24h;
        self.notice_lines
            .iter()
            .rev()
            .map(|n| {
                let text = if n.count > 1 {
                    format!("{} ({} times)", n.text, n.count)
                } else {
                    n.text.clone()
                };
                (text, crate::backend::ist_clock_words(n.at, use_24h))
            })
            .collect()
    }

    // ---- Settings (R10 to R14): the switches ride one UpdateSettings, sent from the window ----

    /// One UpdateSettings to the backend. The service judges the loosening (R22).
    pub fn save_settings(&mut self, settings: Settings) {
        self.send(Request::Change {
            change: Change::UpdateSettings { settings },
        });
    }

    /// The locked flag of the live status (R22): the window disables the controls that would
    /// loosen while it is on.
    pub fn locked(&self) -> bool {
        self.status.as_ref().is_some_and(|st| st.locked)
    }

    /// True when the Chrome "Allow" of Settings is refused: R28 lets Chrome in only while
    /// no block is active and none is scheduled, and the service counts test blocks too
    /// (R31), so the Chrome controls stay disabled for a test's duration as well, with the
    /// words that say so (finding 3 of the Status hunt, 22 Nov 2026). A scheduled real
    /// block already turns `locked` on, which this includes. With no trusted time the
    /// answer fails closed: a test counts until it is provably ended (R26, R27).
    pub fn chrome_locked(&self) -> bool {
        let now = self.status.as_ref().and_then(|st| st.trusted_now);
        let boot = crate::backend::boot_id();
        let may_hold = |s: &Schedule| match now {
            None => !s.cancelled,
            Some(t) => !lockdown_core::schedule::has_ended(s, t, &boot),
        };
        self.locked()
            || self
                .state
                .schedules
                .iter()
                .any(|s| s.test_mode && may_hold(s))
    }

    /// R28: allow one Chrome path. The service refuses it while a block is active or
    /// scheduled; the refusal shows in words (R22, R34). RT6W-03: the entry takes the
    /// file's identity from the client helper as add_exe_path does, so the sha256, size
    /// and PE names ride along; when the file cannot be read the entry goes out as before.
    pub fn add_chrome(&mut self, path: &str) {
        let p = path.trim();
        if p.is_empty() {
            self.message = Some("Give the Chrome exe file".to_string());
            return;
        }
        let entry = match lockdown_client::app_entry(p) {
            Ok(entry) => entry,
            Err(_) => {
                let name = std::path::Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map_or_else(|| p.to_string(), ToString::to_string);
                AppEntry {
                    path: p.to_string(),
                    name,
                    original_filename: None,
                    product_name: None,
                    sha256: None,
                    size: None,
                    signer: None,
                }
            }
        };
        self.send(Request::Change {
            change: Change::AllowChrome { entry },
        });
    }

    /// R28: remove one Chrome path again. A removal is stricter, so it passes while locked.
    pub fn remove_chrome(&mut self, i: usize) {
        let mut settings = self.state.settings.clone();
        if i >= settings.chrome_allowed.len() {
            return;
        }
        settings.chrome_allowed.remove(i);
        self.send(Request::Change {
            change: Change::UpdateSettings { settings },
        });
    }

    // ---- Lists (R15, R3 to R6) ----

    pub fn pick_list(&mut self, i: i32) {
        if self.state.lists.is_empty() {
            return;
        }
        self.list_index = (i.clamp(0, 128) as usize).min(self.state.lists.len() - 1);
        // The wizard runs Lists, Duration, Breaks, Start: the list picked here is the one
        // the Start tab blocks, until the user picks another there.
        self.start_index = self.list_index;
    }

    fn change_list(&mut self, set: impl FnOnce(&mut AppList)) {
        let Some(mut list) = self.selected_list().cloned() else {
            return;
        };
        set(&mut list);
        self.send(Request::Change {
            change: Change::UpdateList { list },
        });
    }

    /// The Remove button of row `i` on the Lists page: that app of the chosen list leaves it.
    /// Every copy of the file leaves (the same path twice cannot happen any more, but an
    /// imported list may hold it); on Windows the same path matches in any case.
    /// The service judges whether the edit loosens a running block (R20, R22).
    pub fn remove_app(&mut self, i: usize) {
        let Some(entry) = self.selected_list().and_then(|l| l.apps.get(i)).cloned() else {
            return;
        };
        self.change_list(|l| l.apps.retain(|a| !Self::same_path(&a.path, &entry.path)));
    }

    /// True when the chosen list already holds the file (the same case-insensitive
    /// comparison the picker's add uses): a second entry of one file would show as a
    /// duplicate row and leave with one click of Remove.
    fn on_list(&self, path: &str) -> bool {
        self.selected_list()
            .is_some_and(|l| l.apps.iter().any(|a| Self::same_path(&a.path, path)))
    }

    /// R3 (issue 6 of UX round 2): the app picked from the recent apps of the last session
    /// joins the current list. The picker rides the ComboBox; with no pick yet, the first.
    /// A file the list already holds joins it once more and says so.
    pub fn add_recent_app(&mut self) {
        let picked = self
            .recent
            .get(self.recent_index)
            .or_else(|| self.recent.first())
            .cloned();
        let Some(entry) = picked else {
            self.message = Some("The last session opened no apps".to_string());
            return;
        };
        if self.on_list(&entry.path) {
            self.message = Some("That app is already on the list".to_string());
            return;
        }
        self.change_list(|l| l.apps.push(entry));
    }

    /// The recent apps as the picker's labels (R3): `name (path)` for each.
    pub fn recent_labels(&self) -> Vec<String> {
        self.recent
            .iter()
            .map(|e| format!("{} ({})", e.name, e.path))
            .collect()
    }

    pub fn set_recent_index(&mut self, i: i32) {
        if i >= 0 {
            self.recent_index = (i as usize).min(1000);
        }
    }

    /// R4 in v1: the exe path comes from a text field, for no system packages (no native dialog).
    /// R43: the entry takes the file's identity from the client helper, so it also stores the
    /// SHA-256 and, on Windows, the PE names (RT4W-03). A file the helper cannot read adds
    /// nothing and says why. A file the list already holds joins it once more and says so.
    pub fn add_exe_path(&mut self, path: &str) {
        let p = path.trim();
        if p.is_empty() {
            self.message = Some("Give the exe file".to_string());
            return;
        }
        let entry = match lockdown_client::app_entry(p) {
            Ok(entry) => entry,
            Err(e) => {
                self.message = Some(format!("Cannot read that file: {e}"));
                return;
            }
        };
        if self.on_list(&entry.path) {
            self.message = Some("That app is already on the list".to_string());
            return;
        }
        self.change_list(|l| l.apps.push(entry));
    }

    // ---- The Add apps picker ----

    /// Open the picker on the chosen list, with nothing ticked and no search.
    pub fn open_picker(&mut self) {
        if self.selected_list().is_none() {
            self.message = Some("Make a list first".to_string());
            return;
        }
        self.picker_open = true;
        self.picker_query.clear();
        self.picker_ticked.clear();
    }

    pub fn close_picker(&mut self) {
        self.picker_open = false;
        self.picker_ticked.clear();
    }

    pub fn set_picker_query(&mut self, q: String) {
        self.picker_query = q;
    }

    fn same_path(a: &str, b: &str) -> bool {
        if cfg!(windows) {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    }

    /// The rows the picker shows now: the installed apps that match the search.
    pub fn picker_rows(&self) -> Vec<PickRow> {
        let Some(apps) = &self.installed else {
            return Vec::new();
        };
        let on: Vec<&str> = self
            .selected_list()
            .map(|l| l.apps.iter().map(|a| a.path.as_str()).collect())
            .unwrap_or_default();
        crate::installed::filter(apps, &self.picker_query)
            .into_iter()
            .map(|a| PickRow {
                name: a.name.clone(),
                path: a.path.clone(),
                icon: a.icon.clone(),
                ticked: self
                    .picker_ticked
                    .iter()
                    .any(|t| Self::same_path(t, &a.path)),
                on_list: on.iter().any(|p| Self::same_path(p, &a.path)),
            })
            .collect()
    }

    /// Tick or untick row `i` of the rows shown now. A row already on the list stays as it is.
    pub fn toggle_pick(&mut self, i: usize) {
        let Some(row) = self.picker_rows().into_iter().nth(i) else {
            return;
        };
        if row.on_list {
            return;
        }
        if row.ticked {
            self.picker_ticked
                .retain(|t| !Self::same_path(t, &row.path));
        } else {
            self.picker_ticked.push(row.path);
        }
    }

    /// The ticked apps join the chosen list in one change, and the picker closes. A file that
    /// cannot be read is left out and named.
    pub fn add_picked(&mut self) {
        if self.picker_ticked.is_empty() {
            self.message = Some("Tick the apps to add first".to_string());
            return;
        }
        self.message = None;
        let mut entries = Vec::new();
        let mut bad = Vec::new();
        for p in &self.picker_ticked {
            match lockdown_client::app_entry(p) {
                Ok(e) => entries.push(e),
                Err(_) => bad.push(p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()),
            }
        }
        let n = entries.len();
        if n > 0 {
            self.change_list(|l| {
                for e in entries {
                    if !l.apps.iter().any(|a| Self::same_path(&a.path, &e.path)) {
                        l.apps.push(e);
                    }
                }
            });
        }
        if self.message.is_none() {
            self.message = Some(if bad.is_empty() {
                format!("Added {n} app{}", if n == 1 { "" } else { "s" })
            } else {
                format!("Added {n}. Cannot read: {}", bad.join(", "))
            });
        }
        self.picker_open = false;
        self.picker_ticked.clear();
    }

    /// R5: import a list from a file. A bad file shows a note and does not change the saved list.
    pub fn import_from(&mut self, path: &str) {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) => {
                self.message = Some(format!("Cannot read {path}: {e}"));
                return;
            }
        };
        let parsed: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                self.message = Some(format!("Bad list file: {e}"));
                return;
            }
        };
        if parsed.get("format").and_then(|f| f.as_str()) != Some(LIST_FORMAT) {
            self.message = Some("Not a Lockdown list file".to_string());
            return;
        }
        let list = match parsed
            .get("list")
            .cloned()
            .map(serde_json::from_value::<AppList>)
        {
            Some(Ok(list)) => list,
            _ => {
                self.message = Some("The file holds no Lockdown list".to_string());
                return;
            }
        };
        self.send(Request::Change {
            change: Change::CreateList { list },
        });
    }

    /// R6: export the current list to a file. A second import of that file gives the same apps.
    pub fn export_to(&mut self, path: &str) {
        let Some(list) = self.selected_list().cloned() else {
            return;
        };
        let text = match serde_json::to_string_pretty(&serde_json::json!({
            "format": LIST_FORMAT,
            "list": list,
        })) {
            Ok(t) => t + "\n",
            Err(e) => {
                self.message = Some(format!("Cannot write {path}: {e}"));
                return;
            }
        };
        match std::fs::write(path, text) {
            Ok(()) => self.message = Some(format!("Saved {path}")),
            Err(e) => self.message = Some(format!("Cannot write {path}: {e}")),
        }
    }

    /// R15 (owner, 24 Nov 2026): the one list, always an allow list. A second list is
    /// refused here, before the service refuses it too.
    pub fn new_list(&mut self, name: &str) {
        let n = name.trim();
        if n.is_empty() {
            self.message = Some("Name the new list".to_string());
            return;
        }
        if self
            .state
            .lists
            .iter()
            .any(|l| !l.id.starts_with(SELF_CHECK_ID_PREFIX))
        {
            self.message = Some(
                "Lockdown has one list, and it is an allow list. Edit that list on Lists."
                    .to_string(),
            );
            return;
        }
        let now = now_millis();
        self.send(Request::Change {
            change: Change::CreateList {
                list: AppList {
                    id: format!("list-{now}"),
                    name: n.to_string(),
                    kind: ListKind::Allow,
                    apps: Vec::new(),
                },
            },
        });
        // The new list is the chosen one, so its apps can be added at once.
        if let Some(i) = self.state.lists.iter().rposition(|l| l.name == n) {
            self.list_index = i;
            self.start_index = i;
        }
    }

    /// The list picker of the Schedules form (issue 5): which list the new schedule blocks.
    pub fn set_schedule_list_index(&mut self, i: i32) {
        self.schedule_list_index =
            (i.clamp(0, 512) as usize).min(self.state.lists.len().saturating_sub(1));
    }

    /// The kind of a new list: always Allow (owner, 24 Nov 2026), whatever is passed.
    pub fn set_new_list_kind(&mut self, _i: i32) {
        self.new_list_kind = 0;
    }

    // ---- Duration (R7, R8) ----

    pub fn set_sched_date(&mut self, s: String) {
        self.sched_date = s;
    }

    pub fn set_sched_time(&mut self, s: String) {
        self.sched_time = s;
    }

    // The end of the Schedules form's own schedule (issue 1 of UX round 2).

    pub fn set_sched_end_kind(&mut self, i: i32) {
        // Until restart is gone (owner, 23 Nov 2026): a fixed length or a fixed end only.
        self.sched_end_kind = i.clamp(0, 1) as usize;
    }

    pub fn set_sched_lasts_h(&mut self, s: String) {
        self.sched_lasts_h = s;
    }

    pub fn set_sched_lasts_m(&mut self, s: String) {
        self.sched_lasts_m = s;
    }

    pub fn set_sched_end_date(&mut self, s: String) {
        self.sched_end_date = s;
    }

    pub fn set_sched_end_time(&mut self, s: String) {
        self.sched_end_time = s;
    }

    /// The start instant of the Schedules form: its own date and time fields, in IST. `None`
    /// leaves the note to say what is missing, and nothing is sent.
    pub fn start_instant(&mut self) -> Option<Millis> {
        match (parse_date(&self.sched_date), parse_time(&self.sched_time)) {
            (Some((y, mo, d)), Some((h, mi))) => Some(ist::from_ist(y, mo, d, h, mi)),
            _ => {
                self.message = Some(
                    "The schedule needs a start date as YYYY-MM-DD and a time as HH:MM".to_string(),
                );
                None
            }
        }
    }

    /// The end rule from the Schedules form's own fields (issue 1 of UX round 2): Lasts
    /// counts hours and minutes from the start, Ends at holds an IST date and time, and
    /// Until restart ends at the next boot. `None` means refused: the message says what is
    /// missing and the caller sends nothing. An end that is not after the start is refused
    /// here, so the confirm (R19) never opens over a block that cannot apply.
    fn sched_end_rule(&mut self, start: Millis) -> Option<EndRule> {
        if self.sched_end_kind == 1 {
            let (Some((y, mo, d)), Some((h, mi))) = (
                parse_date(&self.sched_end_date),
                parse_time(&self.sched_end_time),
            ) else {
                self.message =
                    Some("Ends at needs the date as YYYY-MM-DD and the time as HH:MM".to_string());
                return None;
            };
            let end = ist::from_ist(y, mo, d, h, mi);
            if end <= start {
                self.message = Some(END_NOT_AFTER_START.to_string());
                return None;
            }
            return Some(EndRule::At { end });
        }
        let h = parse_lasts(&self.sched_lasts_h, 2_000);
        let m = parse_lasts(&self.sched_lasts_m, 1_439);
        match (h, m) {
            (Some(h), Some(m)) if h * 60 + m > 0 => Some(EndRule::At {
                end: start.saturating_add((h * 60 + m) * 60_000),
            }),
            _ => {
                self.message =
                    Some("Lasts needs hours and minutes as numbers, at least one minute.".into());
                None
            }
        }
    }

    /// A warning over the Start panel when the block would surprise: an allow list with no
    /// app blocks every app but the system's own.
    pub fn start_warning(&self) -> String {
        match self.state.lists.get(self.start_index) {
            Some(l) if l.kind == ListKind::Allow && l.apps.is_empty() => format!(
                "{} has no apps. During the block only Windows itself can run: add the apps you need first.",
                l.name
            ),
            Some(l) if l.kind == ListKind::Block && l.apps.is_empty() => format!(
                "{} has no apps, so the block closes nothing but Chrome. Add apps first.",
                l.name
            ),
            _ => String::new(),
        }
    }

    /// The Start page's end line, from the Duration page: `For 1 h 30 min, until 4:13 PM.`
    pub fn start_until_text(&self) -> String {
        let now = self.trusted_now().unwrap_or_else(now_millis);
        let use_24h = self.state.settings.use_24h;
        match self.start_end_kind {
            1 => match (
                parse_date(&self.start_end_date),
                parse_time(&self.start_end_time),
            ) {
                (Some((y, mo, d)), Some((h, mi))) => format!(
                    "Until {}.",
                    friendly(ist::from_ist(y, mo, d, h, mi), now, use_24h)
                ),
                _ => "Pick the end date and time.".to_string(),
            },
            _ => match self.start_lasts_minutes() {
                Some(m) => format!(
                    "For {}, until {}.",
                    length_words(m),
                    friendly(now + i64::from(m) * 60_000, now, use_24h)
                ),
                None => "Pick the length.".to_string(),
            },
        }
    }

    /// The preset the Duration page marks: the timer's minutes when the timer is picked.
    pub fn preset_minutes(&self) -> i32 {
        if self.start_end_kind != 0 {
            return 0;
        }
        self.start_lasts_minutes().map_or(0, |m| m as i32)
    }

    /// The summary line of the Schedules form (issue 1 of UX round 2): its list, its
    /// repeat, and its own start and end in one line, read from the fields the save would
    /// use, at the current clock. It reads like the round-2 example: `Blocks the apps in
    /// Focus every weekday, 9:00 AM to 1:00 PM IST, until Thu 17 Dec. Breaks: 5 minutes
    /// after every 25.`
    pub fn schedule_summary_text(&self) -> String {
        self.schedule_summary_at(now_millis())
    }

    /// The same line at a given clock, so the test can freeze the day (R13).
    pub fn schedule_summary_at(&self, now: Millis) -> String {
        let Some(list) = self.state.lists.get(self.schedule_list_index) else {
            return "Pick a list first: the Schedules form blocks the apps on one list."
                .to_string();
        };
        let list = list.name.as_str();
        let use_24h = self.state.settings.use_24h;
        let breaks = self.sched_breaks_line();
        let Some(start) = (match (parse_date(&self.sched_date), parse_time(&self.sched_time)) {
            (Some((y, mo, d)), Some((h, mi))) => Some(ist::from_ist(y, mo, d, h, mi)),
            _ => None,
        }) else {
            return "The schedule needs a start: a date as YYYY-MM-DD and a time as HH:MM."
                .to_string();
        };
        let start_clock = crate::backend::ist_clock_words(start, use_24h);
        // The start's day stands where the repeat clause stands for a repeat (issue 3).
        let day = {
            let d = friendly_date(start, now);
            match d.as_str() {
                "Today" => "today".to_string(),
                "Tomorrow" => "tomorrow".to_string(),
                _ => format!("on {d}"),
            }
        };
        let end = if self.sched_end_kind == 1 {
            match (
                parse_date(&self.sched_end_date),
                parse_time(&self.sched_end_time),
            ) {
                (Some((y, mo, d)), Some((h, mi))) => ist::from_ist(y, mo, d, h, mi),
                _ => {
                    return "The end needs a date as YYYY-MM-DD and a time as HH:MM.".to_string();
                }
            }
        } else {
            match (
                parse_lasts(&self.sched_lasts_h, 2_000),
                parse_lasts(&self.sched_lasts_m, 1_439),
            ) {
                (Some(h), Some(m)) if h * 60 + m > 0 => start.saturating_add((h * 60 + m) * 60_000),
                _ => {
                    return "The end needs hours and minutes as numbers, at least one minute."
                        .to_string();
                }
            }
        };
        let end_clock = crate::backend::ist_clock_words(end, use_24h);
        if self.repeat_kind == 0 {
            return format!(
                "Blocks the apps in {list} {day}, {start_clock} to {end_clock} IST.{breaks}"
            );
        }
        let clause = self.repeat_clause();
        match parse_date(&self.repeat_until) {
            Some((y, mo, d)) => format!(
                "Blocks the apps in {list} {clause}, {start_clock} to {end_clock} IST, until {}.{breaks}",
                friendly_date(ist::from_ist(y, mo, d, 23, 59), now)
            ),
            None => format!(
                "Blocks the apps in {list} {clause}, {start_clock} to {end_clock} IST, and the repeat needs a last date.{breaks}"
            ),
        }
    }

    /// The repeat in the summary's clause spot (R46, issue 1 of UX round 2): `every day`,
    /// `every weekday` for Monday to Friday, or the picked days as `on Mon, Wed`.
    fn repeat_clause(&self) -> String {
        let chosen: Vec<usize> = (0..7).filter(|i| self.repeat_days[*i]).collect();
        if self.repeat_kind == 1 || chosen.len() == 7 {
            return "every day".to_string();
        }
        if self.repeat_kind == 2 && chosen.len() == 5 && chosen.iter().all(|d| *d <= 4) {
            return "every weekday".to_string();
        }
        if chosen.is_empty() {
            return "on no day of the week yet".to_string();
        }
        let days: Vec<&str> = chosen.iter().map(|i| WEEKDAYS[*i]).collect();
        format!("on {}", days.join(", "))
    }

    // ---- Breaks (R9) ----

    /// The Pomodoro minutes. Typing them picks Pomodoro on the Breaks tab.
    pub fn set_breaks(&mut self, work: String, brk: String) {
        self.work_min = work;
        self.break_min = brk;
        self.break_mode = 1;
    }

    /// The Breaks tab's choice: 0 no breaks, 1 Pomodoro, 2 Allowance.
    pub fn set_break_mode(&mut self, i: i32) {
        self.break_mode = i.clamp(0, 2) as usize;
    }

    pub fn set_allowance_min(&mut self, s: String) {
        self.allowance_min = s;
        self.break_mode = 2;
    }

    /// The allowance minutes when the Breaks tab picks Allowance and the count is 1 to 1440.
    fn allowance_now(&self) -> Option<u32> {
        allowance_of(self.break_mode, &self.allowance_min)
    }

    /// The breaks part of a New block summary line, from its Breaks choice. Only the tests
    /// read it now: the Schedules summary uses the form's own breaks.
    #[cfg(test)]
    pub fn breaks_line(&self) -> String {
        let block = match self.start_end_kind {
            0 => self.start_lasts_minutes().map(u64::from),
            _ => self
                .start_end_instant()
                .map(|end| (end.saturating_sub(self.clock_now()).max(0) / 60_000) as u64),
        };
        breaks_line_of(
            self.break_mode,
            &self.work_min,
            &self.break_min,
            &self.allowance_min,
            block,
        )
    }

    // ---- the Schedules form's own breaks (owner, 23 Nov 2026) ----

    pub fn set_sched_break_mode(&mut self, i: i32) {
        self.sched_break_mode = i.clamp(0, 2) as usize;
    }

    pub fn set_sched_breaks(&mut self, work: String, brk: String) {
        self.sched_work_min = work;
        self.sched_break_min = brk;
        self.sched_break_mode = 1;
    }

    pub fn set_sched_allowance_min(&mut self, s: String) {
        self.sched_allowance_min = s;
        self.sched_break_mode = 2;
    }

    fn sched_allowance_now(&self) -> Option<u32> {
        allowance_of(self.sched_break_mode, &self.sched_allowance_min)
    }

    /// The minutes of one occurrence of the Schedules form's block, when the fields give it.
    fn sched_block_minutes(&self) -> Option<u64> {
        let start = match (parse_date(&self.sched_date), parse_time(&self.sched_time)) {
            (Some((y, mo, d)), Some((h, mi))) => ist::from_ist(y, mo, d, h, mi),
            _ => return None,
        };
        let end = if self.sched_end_kind == 1 {
            let (Some((y, mo, d)), Some((h, mi))) = (
                parse_date(&self.sched_end_date),
                parse_time(&self.sched_end_time),
            ) else {
                return None;
            };
            ist::from_ist(y, mo, d, h, mi)
        } else {
            let h = parse_lasts(&self.sched_lasts_h, 2_000)?;
            let m = parse_lasts(&self.sched_lasts_m, 1_439)?;
            start.saturating_add((h * 60 + m) * 60_000)
        };
        (end > start).then(|| ((end - start) / 60_000) as u64)
    }

    /// The breaks part of the Schedules summary, from the Schedules form's own choice.
    pub fn sched_breaks_line(&self) -> String {
        breaks_line_of(
            self.sched_break_mode,
            &self.sched_work_min,
            &self.sched_break_min,
            &self.sched_allowance_min,
            self.sched_block_minutes(),
        )
    }

    /// The words under the Schedules form's Breaks row.
    pub fn sched_breaks_words(&self) -> String {
        match self.sched_break_mode {
            1 => "A break after every work span.".to_string(),
            2 => match self.sched_block_minutes() {
                Some(b) => format!(
                    "Free minutes to spend from Now, in pieces. At most {} for this block (1 free to 3 locked).",
                    schedule::max_allowance_min(b)
                ),
                None => "Free minutes to spend from Now, in pieces. At most 1 free to 3 locked."
                    .to_string(),
            },
            _ => "The block holds the whole time.".to_string(),
        }
    }

    fn parse_breaks_of(&mut self, work: &str, brk: &str) -> Option<Breaks> {
        let work = parse_minutes(work);
        let brk = parse_minutes(brk);
        let (Some(w), Some(b)) = (work, brk) else {
            self.message = Some("Breaks needs the work and break minutes".to_string());
            return None;
        };
        if b >= w {
            self.message = Some("The break must be shorter than the work span".to_string());
            return None;
        }
        Some(Breaks {
            work_min: w,
            break_min: b,
        })
    }

    // ---- Start (R21, R31) ----

    pub fn set_start_list(&mut self, i: i32) {
        if self.state.lists.is_empty() {
            return;
        }
        self.start_index = (i.clamp(0, 128) as usize).min(self.state.lists.len() - 1);
        // One chosen list: the Block page's pick is also the list that Add apps changes.
        self.list_index = self.start_index;
    }

    // The Ends row of the Start tab (issue 1 of UX round 3): the same three choices the
    // new-schedule form's Ends row has.

    pub fn set_start_end_kind(&mut self, i: i32) {
        // Until restart is gone (owner, 23 Nov 2026): a fixed length or a fixed end only.
        self.start_end_kind = i.clamp(0, 1) as usize;
    }

    pub fn set_start_lasts_h(&mut self, s: String) {
        self.start_lasts_h = s;
    }

    pub fn set_start_lasts_m(&mut self, s: String) {
        self.start_lasts_m = s;
    }

    pub fn set_start_end_date(&mut self, s: String) {
        self.start_end_date = s;
    }

    pub fn set_start_end_time(&mut self, s: String) {
        self.start_end_time = s;
    }

    /// The Start tab's Lasts total in minutes (R21): what Change::StartNow carries today.
    pub fn start_lasts_minutes(&self) -> Option<u32> {
        parse_start_lasts(&self.start_lasts_h, &self.start_lasts_m)
    }

    /// The trusted now of the live status (R23): `None` while no trusted time is known (R26).
    fn trusted_now(&self) -> Option<Millis> {
        self.status.as_ref().and_then(|st| st.trusted_now)
    }

    /// The Breaks tab's span when it stands (R9): the same validity the summary's words use
    /// (`b < w`, both counts in range). `None` sends no breaks and reads "Breaks: none.".
    fn breaks_now(&self) -> Option<Breaks> {
        if self.break_mode != 1 {
            return None;
        }
        match (
            parse_minutes(&self.work_min),
            parse_minutes(&self.break_min),
        ) {
            (Some(w), Some(b)) if b < w => Some(Breaks {
                work_min: w,
                break_min: b,
            }),
            _ => None,
        }
    }

    /// R21 with issue 1 of UX round 3: a block now on the chosen list, with the Starts tab's
    /// own end. `Lasts` keeps `Change::StartNow { minutes }` as today. `Ends at` and
    /// `Until restart` send `Change::AddSchedule` that starts at the trusted now
    /// (status.trusted_now); with no trusted time nothing goes out (R26, fail closed), and
    /// the same for an end the fields cannot give. The service keeps its own lock rules (R22).
    /// Neither kind can be undone, so both wait for the confirm (R19). The boot id of an
    /// Until-restart end comes from the backend; see `backend::boot_id`.
    pub fn start_now(&mut self) {
        let Some(list) = self.state.lists.get(self.start_index).cloned() else {
            self.message = Some("Pick a list first".to_string());
            return;
        };
        if self.break_mode == 2 && self.allowance_now().is_none() {
            self.message = Some("Allowance needs the free minutes, 1 to 1440.".to_string());
            return;
        }
        if self.break_mode == 1 && self.breaks_now().is_none() {
            self.message = Some(
                "Pomodoro needs work and break minutes (1 to 120), the break shorter.".to_string(),
            );
            return;
        }
        // A plain timer with no intention stays one StartNow; anything more rides a schedule
        // that starts at the trusted now, since only a schedule carries it.
        let intention = self.intention_now();
        let plain = self.break_mode == 0 && intention.is_none();
        if self.start_end_kind == 0 && plain {
            let Some(minutes) = self.start_lasts_minutes() else {
                self.message = Some(
                    "Lasts needs hours and minutes as numbers, at least one minute in all."
                        .to_string(),
                );
                return;
            };
            let start = now_millis();
            self.save(Change::StartNow {
                list_id: list.id,
                minutes,
                id: format!("now-{start}"),
            });
            return;
        }
        let Some(t) = self.trusted_now() else {
            self.message =
                Some("Start now waits for the trusted time: none is known yet.".to_string());
            return;
        };
        let end = if self.start_end_kind == 0 {
            // A timer with breaks or an allowance: the same length, as a schedule that
            // starts at the trusted now, so the breaks ride along.
            let Some(minutes) = self.start_lasts_minutes() else {
                self.message = Some(
                    "Lasts needs hours and minutes as numbers, at least one minute in all."
                        .to_string(),
                );
                return;
            };
            EndRule::At {
                end: t + i64::from(minutes) * 60_000,
            }
        } else {
            match (
                parse_date(&self.start_end_date),
                parse_time(&self.start_end_time),
            ) {
                (Some((y, mo, d)), Some((h, mi))) => {
                    let end = ist::from_ist(y, mo, d, h, mi);
                    if end <= t {
                        // The block starts at the trusted now, so a passed end can never
                        // apply: refuse here, before the confirm (R19) says its scary words.
                        self.message = Some(END_NOT_AFTER_START.to_string());
                        return;
                    }
                    EndRule::At { end }
                }
                _ => {
                    self.message = Some(
                        "Ends at needs the date as YYYY-MM-DD and the time as HH:MM".to_string(),
                    );
                    return;
                }
            }
        };
        if let Some(m) = allowance_over_cap(self.allowance_now(), &end, t) {
            self.message = Some(m);
            return;
        }
        self.save(Change::AddSchedule {
            schedule: Schedule {
                id: format!("now-{t}"),
                list_id: list.id,
                start: t,
                end,
                repeat: None,
                breaks: self.breaks_now(),
                test_mode: false,
                cancelled: false,
                allowance_min: self.allowance_now(),
                intention,
            },
        });
    }

    /// The Duration tab's presets: one click sets the timer to that many minutes.
    pub fn set_preset(&mut self, minutes: i32) {
        let m = minutes.clamp(1, 525_600);
        self.start_end_kind = 0;
        self.start_lasts_h = (m / 60).to_string();
        self.start_lasts_m = (m % 60).to_string();
    }

    /// R31: test mode, 5 to 10 minutes. It can be cancelled, so it needs no confirm.
    pub fn start_test(&mut self, minutes: u32) {
        let Some(list) = self.state.lists.get(self.start_index).cloned() else {
            self.message = Some("Pick a list first".to_string());
            return;
        };
        let minutes = minutes.clamp(5, 10);
        let start = now_millis();
        if self.send(Request::Change {
            change: Change::StartTest {
                list_id: list.id,
                minutes,
                id: format!("test-{start}"),
            },
        }) {
            self.tab = Tab::Status;
        }
    }

    // ---- Schedules (R16, R18) ----

    /// The id of a new schedule: the start, the list and a counter when one with the same
    /// parts is already saved (R17: two schedules may share one start, so the start alone
    /// cannot be the id). Every id is unique, so no save is refused for a taken id.
    fn unused_schedule_id(&self, start: Millis, list_id: &str) -> String {
        let base = format!("sch-{start}-{list_id}");
        let mut id = base.clone();
        let mut n = 2u32;
        while self.state.schedules.iter().any(|s| s.id == id) {
            id = format!("{base}-{n}");
            n += 1;
        }
        id
    }

    /// A new schedule from the Schedules form's own fields (issue 5, issue 1 of UX round
    /// 2): its own list, start date and time (IST), end (Lasts, Ends at, or Until restart),
    /// breaks, and repeat — all from its own tab; the Duration tab feeds nothing. R18: once
    /// saved it is fixed, it cannot be undone, so it waits for the confirm (R19). A repeat
    /// without a last date, or with an occurrence longer than 24 hours, is refused here and
    /// sends nothing (R46).
    pub fn new_schedule(&mut self) {
        let Some(list) = self.state.lists.get(self.schedule_list_index).cloned() else {
            return;
        };
        let breaks = match self.sched_break_mode {
            1 => match self
                .parse_breaks_of(&self.sched_work_min.clone(), &self.sched_break_min.clone())
            {
                Some(b) => Some(b),
                None => return,
            },
            _ => None,
        };
        let allowance = self.sched_allowance_now();
        if self.sched_break_mode == 2 && allowance.is_none() {
            self.message = Some("Allowance needs the free minutes.".to_string());
            return;
        }
        let Some(start) = self.start_instant() else {
            return;
        };
        let Some(end_rule) = self.sched_end_rule(start) else {
            // The refusal set the message; nothing waits and nothing is sent.
            return;
        };
        if let Some(m) = allowance_over_cap(allowance, &end_rule, start) {
            self.message = Some(m);
            return;
        }
        let Some(repeat) = self.build_repeat(start, &end_rule) else {
            // The refusal set the message; nothing waits and nothing is sent (R46).
            return;
        };
        self.save(Change::AddSchedule {
            schedule: Schedule {
                id: self.unused_schedule_id(start, &list.id),
                list_id: list.id,
                start,
                end: end_rule,
                repeat,
                breaks,
                test_mode: false,
                cancelled: false,
                allowance_min: allowance,
                intention: None,
            },
        });
    }

    /// The repeat for a new schedule, built exactly as model.rs defines it (R46). `None`
    /// means refused: the message is set and the caller sends nothing.
    fn build_repeat(&mut self, start: Millis, end_rule: &EndRule) -> Option<Option<Repeat>> {
        if self.repeat_kind == 0 {
            return Some(None);
        }
        let EndRule::At { end } = end_rule else {
            self.message = Some(
                "A repeating schedule needs its own end; until restart never ends.".to_string(),
            );
            return None;
        };
        if end.saturating_sub(start) > DAY_MS {
            self.message = Some(
                "One occurrence of a repeat lasts at most 24 hours; make the block shorter."
                    .to_string(),
            );
            return None;
        }
        let days_empty = self.repeat_kind == 2 && (0..7).all(|i| !self.repeat_days[i]);
        if days_empty {
            self.message = Some("Pick at least one day of the week.".to_string());
            return None;
        }
        let Some((y, mo, d)) = parse_date(&self.repeat_until) else {
            self.message = Some("A repeat needs a last date, as YYYY-MM-DD.".to_string());
            return None;
        };
        let until = ist::from_ist(y, mo, d, 23, 59);
        if until <= start {
            self.message =
                Some("The last date of the repeat is past; pick a later day.".to_string());
            return None;
        }
        if self.repeat_kind == 2 {
            let days: Vec<u8> = (0..7)
                .filter(|i| self.repeat_days[*i as usize])
                .map(|i| i as u8)
                .collect();
            return Some(Some(Repeat::Weekdays { days, until }));
        }
        Some(Some(Repeat::Daily { until }))
    }

    // ---- the repeat picker of the Schedules tab (R46) ----

    pub fn set_repeat_kind(&mut self, i: i32) {
        self.repeat_kind = i.clamp(0, 2) as usize;
    }

    pub fn set_repeat_day(&mut self, i: usize, on: bool) {
        if i < 7 {
            self.repeat_days[i] = on;
        }
    }

    pub fn set_repeat_until(&mut self, s: String) {
        self.repeat_until = s;
    }

    /// The seven day checkboxes, Monday first (R46).
    pub fn day_rows(&self) -> Vec<(String, bool)> {
        const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
        DAYS.iter()
            .enumerate()
            .map(|(i, d)| (d.to_string(), self.repeat_days[i]))
            .collect()
    }

    // ---- list edits: rename, delete, add by name ----

    /// Rename the chosen list. A name change neither adds nor removes an app.
    pub fn rename_list(&mut self, name: &str) {
        let n = name.trim();
        if n.is_empty() {
            self.message = Some("Give the list a name".to_string());
            return;
        }
        let n = n.to_string();
        self.change_list(|l| l.name = n);
    }

    /// True when a schedule that has not ended uses the chosen list — the service's own rule
    /// for DeleteList (lock.rs). The Delete button follows this one rule: another list's
    /// running block does not stop deleting an unused list.
    pub fn chosen_list_in_use(&self) -> bool {
        let Some(list) = self.selected_list() else {
            return false;
        };
        let now = self.status.as_ref().and_then(|st| st.trusted_now);
        lockdown_core::lock::list_in_use(&self.state, &list.id, now, &crate::backend::boot_id())
    }

    /// Delete the chosen list. The service refuses it while a block uses the list.
    pub fn delete_list(&mut self) {
        let Some(list) = self.selected_list().cloned() else {
            return;
        };
        self.send(Request::Change {
            change: Change::DeleteList { id: list.id },
        });
        if self.message.is_none() {
            self.message = Some(format!("Deleted {}", list.name));
        }
    }

    /// Add an app by a bare name such as `notepad` or `chrome.exe`: the first match on the
    /// PATH, in System32 or under App Paths (Windows). A full path goes as it is.
    pub fn add_by_name(&mut self, name: &str) {
        let n = name.trim().trim_matches('"');
        if n.is_empty() {
            self.message = Some("Type an app name or a path".to_string());
            return;
        }
        if n.contains('/') || n.contains('\\') {
            self.add_exe_path(n);
            return;
        }
        match crate::resolve::find_exe(n) {
            Some(path) => self.add_exe_path(&path),
            None => {
                self.message = Some(format!(
                    "Lockdown cannot find {n}. Use Add app… and pick the file."
                ))
            }
        }
    }

    /// R31: end one running test now. The hero's End test and the End test of its row
    /// under "Also active" each end exactly that test, so a test stays cancellable while
    /// a real block holds too (finding 1 of the Status hunt, 22 Nov 2026). Any other id
    /// sends nothing: only a running test can be cancelled.
    pub fn end_test(&mut self, id: String) {
        if !self
            .state
            .schedules
            .iter()
            .any(|s| s.id == id && s.test_mode && !s.cancelled)
        {
            return;
        }
        self.send(Request::Change {
            change: Change::CancelTest { id },
        });
    }

    /// R18 addendum: make a one-time block stricter: start it now, and/or end it `minutes`
    /// later, after the confirm. The service judges it (it refuses anything looser).
    pub fn tighten_block(&mut self, id: String, start_now: bool, minutes: i32) {
        let add_minutes = u32::try_from(minutes).unwrap_or(0).min(24 * 60);
        if !start_now && add_minutes == 0 {
            return;
        }
        // The confirm (R19) asks first: the change cannot be undone.
        self.save(Change::TightenSchedule {
            id,
            start_now,
            add_minutes,
        });
    }

    // ---- allowance (Status tab) ----

    /// One row per enforcing block with an allowance: the list's name, the minutes left and
    /// whether a piece runs now.
    pub fn allowance_rows(&self) -> Vec<(String, String, bool, bool)> {
        let Some(st) = &self.status else {
            return Vec::new();
        };
        st.allowance
            .iter()
            .map(|a| {
                let left_ms = a.budget_ms.saturating_sub(a.used_ms);
                let left = allowance_left_words(left_ms);
                let label = crate::notices::label(&st.state, &a.schedule_id);
                (label, left, a.running, !a.running && left_ms > 0)
            })
            .collect()
    }

    /// Use allowance: one free piece of the block on row `i` starts now.
    pub fn start_allowance(&mut self, i: usize) {
        let Some(id) = self.allowance_id(i) else {
            return;
        };
        self.send(Request::Change {
            change: Change::StartAllowance { schedule_id: id },
        });
    }

    /// End allowance: the piece on row `i` ends now and the block enforces again.
    pub fn stop_allowance(&mut self, i: usize) {
        let Some(id) = self.allowance_id(i) else {
            return;
        };
        self.send(Request::Change {
            change: Change::StopAllowance { schedule_id: id },
        });
    }

    fn allowance_id(&self, i: usize) -> Option<String> {
        self.status
            .as_ref()?
            .allowance
            .get(i)
            .map(|a| a.schedule_id.clone())
    }

    /// The apps Lockdown closed or minimized lately, newest first, one row per app: the
    /// name, why it was blocked ("Not on Coding", "Settings lock", "Chrome"), the path (the
    /// row's tooltip), and when. Helpers of Windows itself that the user never opened are
    /// left out.
    pub fn blocked_rows(&self) -> Vec<(String, String, String, String)> {
        let Some(st) = &self.status else {
            return Vec::new();
        };
        let now = st.trusted_now.unwrap_or_else(now_millis);
        let mut seen: Vec<String> = Vec::new();
        st.recent_blocked
            .iter()
            .filter(|b| !crate::focus::is_system_noise(&b.name, &b.path))
            .filter_map(|b| {
                let label = app_label(&b.name);
                if label.is_empty() || seen.contains(&label) {
                    return None;
                }
                seen.push(label.clone());
                let at = if b.at > 0 {
                    friendly(b.at, now, self.state.settings.use_24h)
                } else {
                    String::new()
                };
                let reason = crate::focus::blocked_reason(&st.state, b);
                Some((label, reason, b.path.clone(), at))
            })
            .collect()
    }
}

/// A length in words: `45 min`, `1 hour`, `2 h 30 min`, `1 day`.
pub fn length_words(m: u32) -> String {
    match (m / 60, m % 60) {
        (0, mm) => format!("{mm} min"),
        (24, 0) => "1 day".to_string(),
        (1, 0) => "1 hour".to_string(),
        (h, 0) => format!("{h} hours"),
        (h, mm) => format!("{h} h {mm} min"),
    }
}

/// The minutes left of an allowance, in words: `12 min left`, `40 s left`, `used up`.
pub fn allowance_left_words(left_ms: u64) -> String {
    if left_ms == 0 {
        return "used up".to_string();
    }
    if left_ms < 60_000 {
        return format!("{} s left", left_ms.div_ceil(1000));
    }
    format!("{} min left", left_ms.div_ceil(60_000))
}

/// The friendly name of an app: the product name when the file has one, else the file name
/// without `.exe`, with its first letter in capitals: `notepad.exe` reads `Notepad`.
pub fn app_label(name: &str) -> String {
    let base = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".EXE"))
        .unwrap_or(name);
    // The Windows tools Lockdown closes to protect a block, by the names people know.
    for (exe, label) in [
        ("SystemSettings", "Windows Settings"),
        ("Taskmgr", "Task Manager"),
        ("regedit", "Registry Editor"),
        ("mmc", "Management Console"),
    ] {
        if base.eq_ignore_ascii_case(exe) {
            return label.to_string();
        }
    }
    let mut c = base.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// The label of one list row: the product name when the PE file gives one, else app_label.
pub fn entry_label(e: &AppEntry) -> String {
    match e.product_name.as_deref().map(str::trim) {
        Some(p)
            if !p.is_empty() && !p.eq_ignore_ascii_case("Microsoft® Windows® Operating System") =>
        {
            p.to_string()
        }
        _ => app_label(&e.name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{BackendCall, FakeBackend};
    use lockdown_core::model::State;

    fn state_one_list() -> State {
        State {
            settings: Settings::default(),
            lists: vec![AppList {
                id: "l1".into(),
                name: "Coding".into(),
                kind: ListKind::Allow,
                apps: Vec::new(),
            }],
            ..State::default()
        }
    }

    #[test]
    fn r42_ui_tabs() {
        // The tab titles in order (R42).
        assert_eq!(
            tab_titles(),
            [
                "Settings",
                "Lists",
                "Duration",
                "Breaks",
                "Start",
                "Schedules",
                "Now"
            ]
        );
        // The window opens on Now (owner, 23 Nov 2026); with no list yet, on New block,
        // which makes the first list.
        assert_eq!(initial_tab(&state_one_list()), Tab::Status);
        assert_eq!(initial_tab(&State::default()), Tab::Start);
        let vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        assert_eq!(vm.tab, Tab::Status);
        assert_eq!(vm.selected_list().map(|l| l.apps.len()), Some(0));
        assert_eq!(vm.selected_list().map(|l| l.id.as_str()), Some("l1"));
    }

    /// R18 addendum: "+15 min" waits for the confirm, which names the new end; Yes sends one
    /// TightenSchedule.
    #[test]
    fn tighten_block_waits_for_the_confirm() {
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.start_now();
        vm.confirm();
        vm.refresh();
        let id = vm.state.schedules[0].id.clone();
        let EndRule::At { end } = vm.state.schedules[0].end else {
            panic!("expected an end time");
        };
        vm.tighten_block(id.clone(), false, 15);
        assert!(vm.confirm_needed());
        let pending = vm
            .pending_schedule(end - 60_000)
            .expect("the block after the change");
        assert_eq!(
            pending.end,
            EndRule::At {
                end: end + 15 * 60_000
            }
        );
        vm.cancel();
        assert_eq!(vm.sent_changes().len(), 1);
        vm.tighten_block(id.clone(), false, 15);
        vm.confirm();
        assert_eq!(
            vm.sent_changes().last(),
            Some(&Change::TightenSchedule {
                id,
                start_now: false,
                add_minutes: 15
            })
        );
        // Nothing to change: nothing waits.
        vm.tighten_block("x".to_string(), false, 0);
        assert!(!vm.confirm_needed());
    }

    #[test]
    fn r31_end_test_reads_its_row_beside_a_real_block() {
        // Finding 1 of the Status hunt (22 Nov 2026): while a real block leads Status, the
        // running test shows under "Also active"; its End test ends exactly that test.
        let now = ist::from_ist(2026, 11, 19, 15, 0);
        let mut state = state_one_list_trusted(now);
        state.schedules.push(Schedule {
            id: "real".into(),
            list_id: "l1".into(),
            start: now - 60_000,
            end: EndRule::At {
                end: now + 60 * 60_000,
            },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        });
        let test = Schedule {
            id: "test-1".into(),
            list_id: "l1".into(),
            start: now - 60_000,
            end: EndRule::At {
                end: now + 5 * 60_000,
            },
            repeat: None,
            breaks: None,
            test_mode: true,
            cancelled: false,
            allowance_min: None,
            intention: None,
        };
        state.schedules.push(test);
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                now: Some(now),
                time_ok: true,
                ..Default::default()
            }),
            state,
        );
        vm.refresh();
        let st = vm.status.clone().expect("a status");
        // Both hold, and the real block leads Status (focus::hero).
        assert!(st.enforcing_ids.contains(&"real".to_string()));
        assert!(st.enforcing_ids.contains(&"test-1".to_string()));
        assert_eq!(crate::focus::hero(&st).map(|h| h.id), Some("real".into()));
        // The test row's End test ends the test only.
        vm.end_test("test-1".into());
        assert!(
            vm.state
                .schedules
                .iter()
                .any(|s| s.id == "test-1" && s.cancelled),
            "the test block ended"
        );
        assert!(
            vm.state
                .schedules
                .iter()
                .any(|s| s.id == "real" && !s.cancelled),
            "the real block keeps running"
        );
        // End test never touches a real block: nothing is sent for its id.
        vm.end_test("real".into());
        let cancelled_real = vm
            .sent_changes()
            .iter()
            .any(|c| matches!(c, Change::CancelTest { id } if id == "real"));
        assert!(!cancelled_real);
    }

    #[test]
    fn r55_confirm_quotes_the_changed_schedule_not_the_pick_list() {
        // Finding 2 of the Status hunt (22 Nov 2026): the also-blocked and will-close lines
        // of a confirm describe the schedule the pending change touches, never the New
        // block page's picked list. A running block that only ends later closes nothing,
        // so its confirm names no app.
        let now = ist::from_ist(2026, 11, 19, 15, 0);
        let found = |name: &str, file: &str| FoundApp {
            name: name.into(),
            path: format!("C:\\apps\\{file}"),
            icon: None,
        };
        let entry = |file: &str| AppEntry {
            path: format!("C:\\apps\\{file}"),
            name: file.into(),
            original_filename: None,
            product_name: None,
            sha256: None,
            size: None,
            signer: None,
        };
        let scheduled_once = Schedule {
            id: "sch".into(),
            list_id: "l1".into(),
            start: now + 30 * 60_000,
            end: EndRule::At {
                end: now + 90 * 60_000,
            },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        };
        // "Start now" on a scheduled block of the ALLOW list Coding, while the New block
        // page picks the BLOCK list Games: the confirm's also-blocked line reads Coding.
        let st_a = State {
            lists: vec![
                AppList {
                    id: "l1".into(),
                    name: "Coding".into(),
                    kind: ListKind::Allow,
                    apps: vec![entry("code.exe")],
                },
                AppList {
                    id: "l2".into(),
                    name: "Games".into(),
                    kind: ListKind::Block,
                    apps: vec![entry("steam.exe")],
                },
            ],
            last_trusted: Some(now),
            schedules: vec![scheduled_once.clone()],
            ..State::default()
        };
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                now: Some(now),
                time_ok: true,
                ..Default::default()
            }),
            st_a,
        );
        vm.refresh();
        vm.set_start_list(1);
        vm.running_apps = vec![found("Visual Studio Code", "code.exe")];
        assert_eq!(
            vm.also_blocked_line(),
            "Also blocked: Chrome, Settings, Task Manager.",
            "the Start page quotes its own pick, the Games block list"
        );
        vm.tighten_block("sch".into(), true, 0);
        assert!(vm.confirm_needed());
        assert_eq!(
            vm.confirm_also_line(),
            "Every other app closes.",
            "the confirm quotes the changed schedule's list (Coding)"
        );
        vm.cancel();
        // The same on two BLOCK lists, with a second block running: the will-close names
        // come from the changed schedule's list too, and "+15 min" on the running block
        // closes nothing new, so no app is named.
        let mut st_b = State {
            lists: vec![
                AppList {
                    id: "l1".into(),
                    name: "Coding".into(),
                    kind: ListKind::Block,
                    apps: vec![entry("code.exe")],
                },
                AppList {
                    id: "l2".into(),
                    name: "Games".into(),
                    kind: ListKind::Block,
                    apps: vec![entry("steam.exe")],
                },
            ],
            last_trusted: Some(now),
            ..State::default()
        };
        st_b.schedules = vec![
            scheduled_once,
            Schedule {
                id: "run".into(),
                list_id: "l2".into(),
                start: now - 10 * 60_000,
                end: EndRule::At {
                    end: now + 50 * 60_000,
                },
                repeat: None,
                breaks: None,
                test_mode: false,
                cancelled: false,
                allowance_min: None,
                intention: None,
            },
        ];
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                now: Some(now),
                time_ok: true,
                ..Default::default()
            }),
            st_b,
        );
        vm.refresh();
        vm.set_start_list(1);
        vm.running_apps = vec![
            found("Visual Studio Code", "code.exe"),
            found("Steam", "steam.exe"),
        ];
        // The Start page's own line quotes its pick, the Games list.
        assert_eq!(
            vm.will_close_line(),
            "Open now and will close: Steam. Save your work first."
        );
        vm.tighten_block("sch".into(), true, 0);
        assert_eq!(
            vm.confirm_will_close_line(),
            "Open now and will close: Visual Studio Code. Save your work first.",
            "the confirm quotes the changed schedule's list (Coding)"
        );
        vm.cancel();
        vm.tighten_block("run".into(), false, 15);
        assert!(vm.confirm_needed());
        assert_eq!(
            vm.confirm_will_close_line(),
            "",
            "a running block that ends later closes nothing new"
        );
        vm.cancel();
    }

    #[test]
    fn r28_chrome_allow_is_refused_while_a_test_runs() {
        // Finding 3 of the Status hunt (22 Nov 2026): a test alone does not lock (R31),
        // but the service refuses AllowChrome while any block may enforce, tests included
        // (R28), so the Chrome controls stay disabled for the test's duration.
        let now = ist::from_ist(2026, 11, 19, 15, 0);
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                now: Some(now),
                time_ok: true,
                ..Default::default()
            }),
            state_one_list_trusted(now),
        );
        vm.refresh();
        assert!(!vm.locked(), "no block runs and none is scheduled");
        assert!(!vm.chrome_locked(), "Allow is usable");
        vm.start_test(5);
        assert_eq!(vm.tab, Tab::Status);
        assert!(!vm.locked(), "a test alone does not lock (R31)");
        assert!(
            vm.chrome_locked(),
            "the service refuses AllowChrome during a test"
        );
        // Past the test's end: usable again. The trusted now is what may_enforce reads,
        // so it moves past the end too.
        vm.backend_fake().now = Some(now + 6 * 60_000);
        vm.backend_fake().state.last_trusted = Some(now + 6 * 60_000);
        vm.refresh();
        assert!(!vm.chrome_locked());
        // No trusted time: fail closed, a running test still counts (R26, R27).
        vm.backend_fake().now = Some(now);
        vm.backend_fake().state.last_trusted = None;
        vm.refresh();
        assert!(vm.chrome_locked());
        // An ended test no longer holds Allow back.
        let id = vm.state.schedules[0].id.clone();
        vm.end_test(id);
        assert!(!vm.chrome_locked());
    }

    #[test]
    fn r19_confirm_before_save() {
        // Start now waits for the confirm; Cancel sends nothing (R19).
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.start_now();
        assert_eq!(vm.confirm_text(), Some(CONFIRM_TEXT));
        assert!(vm.confirm_needed());
        {
            let Some(fake) = vm.backend.as_any_mut().downcast_ref::<FakeBackend>() else {
                panic!("not the fake backend");
            };
            assert!(fake.sent.is_empty());
        }
        vm.cancel();
        assert!(vm.confirm_text().is_none());
        {
            let fake = vm
                .backend
                .as_any_mut()
                .downcast_ref::<FakeBackend>()
                .unwrap();
            assert!(fake.sent.is_empty());
        }
        vm.start_now();
        vm.confirm();
        {
            let fake = vm
                .backend
                .as_any_mut()
                .downcast_ref::<FakeBackend>()
                .unwrap();
            assert_eq!(fake.sent.len(), 1);
        }
        vm.refresh();
        assert_eq!(vm.state.schedules.len(), 1);
        // A new schedule also cannot be undone, so it waits for the same dialog (R19). The
        // form's own Breaks row set its minutes first, as a user would.
        vm.set_sched_breaks("25".to_string(), "5".to_string());
        vm.new_schedule();
        assert_eq!(vm.confirm_text(), Some(CONFIRM_TEXT));
    }

    #[test]
    fn r03_recent_picker_adds_chosen() {
        // The recent list of the last session feeds a small picker (R3, issue 6 of UX round
        // 2): the chosen row joins the list, not always the first one.
        let state = State {
            lists: vec![AppList {
                id: "l1".into(),
                name: "Coding".into(),
                kind: ListKind::Allow,
                apps: Vec::new(),
            }],
            recent: vec![
                AppEntry {
                    path: "C:\\apps\\code.exe".into(),
                    name: "code.exe".into(),
                    original_filename: None,
                    product_name: None,
                    sha256: None,
                    size: None,
                    signer: None,
                },
                AppEntry {
                    path: "C:\\apps\\game.exe".into(),
                    name: "game.exe".into(),
                    original_filename: None,
                    product_name: None,
                    sha256: None,
                    size: None,
                    signer: None,
                },
            ],
            ..State::default()
        };
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state.clone());
        vm.refresh();
        assert_eq!(vm.recent_labels().len(), 2);
        vm.set_recent_index(1);
        vm.add_recent_app();
        vm.refresh();
        assert_eq!(vm.state.lists[0].apps.len(), 1);
        assert_eq!(
            vm.state.lists[0].apps[0].name, "game.exe",
            "the chosen row joined"
        );
        // With no pick yet, the first recent app joins.
        let mut plain = AppVM::new(
            Box::new(FakeBackend {
                state: state.clone(),
                ..FakeBackend::default()
            }),
            state.clone(),
        );
        plain.refresh();
        plain.add_recent_app();
        plain.refresh();
        assert_eq!(plain.state.lists[0].apps[0].name, "code.exe");
        // A session that opened no apps says so and adds nothing.
        let mut empty = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        empty.refresh();
        empty.add_recent_app();
        assert_eq!(
            empty.message.as_deref(),
            Some("The last session opened no apps")
        );
        assert!(empty.state.lists[0].apps.is_empty());
    }

    #[test]
    fn r13_friendly_dates() {
        // Today, in both clocks (R13, issue 3 of UX round 2). 2026-11-19 is a Thursday.
        let now = ist::from_ist(2026, 11, 19, 16, 58);
        assert_eq!(friendly(now, now, false), "Today 4:58 PM");
        assert_eq!(friendly(now, now, true), "Today 16:58");
        // Tomorrow, at a minute boundary.
        let t = ist::from_ist(2026, 11, 20, 9, 0);
        assert_eq!(friendly(t, now, false), "Tomorrow 9:00 AM");
        assert_eq!(friendly(t, now, true), "Tomorrow 09:00");
        assert_eq!(friendly_date(t, now), "Tomorrow");
        // Another day of the current year: the short date, no year.
        let t = ist::from_ist(2026, 12, 17, 13, 0);
        assert_eq!(friendly(t, now, false), "Thu 17 Dec, 1:00 PM");
        assert_eq!(friendly_date(t, now), "Thu 17 Dec");
        // Another year: the year joins the date.
        let t = ist::from_ist(2027, 3, 8, 10, 5);
        assert_eq!(friendly(t, now, false), "Mon 8 Mar 2027, 10:05 AM");
        assert_eq!(friendly_date(t, now), "Mon 8 Mar 2027");
        // Midnight reads as 12 AM, noon as 12 PM.
        assert_eq!(
            friendly(ist::from_ist(2026, 11, 19, 0, 5), now, false),
            "Today 12:05 AM"
        );
        assert_eq!(
            friendly(ist::from_ist(2026, 11, 19, 12, 0), now, true),
            "Today 12:00"
        );
    }

    /// Point the Schedules form's own "Ends at" fields `hours` from now, as IST text.
    fn set_sched_end_in(vm: &mut AppVM, hours: i64) {
        let (y, mo, d, _, tod) = ist::ist_parts(now_millis() + hours * 3_600_000);
        vm.set_sched_end_date(format!("{y:04}-{mo:02}-{d:02}"));
        vm.set_sched_end_time(format!(
            "{:02}:{:02}",
            tod / 3_600_000,
            (tod % 3_600_000) / 60_000
        ));
    }

    #[test]
    fn r46_repeat_needs_last_date() {
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.set_sched_breaks("25".to_string(), "5".to_string());
        // A daily repeat with no last date is refused before anything is sent (R46).
        vm.set_repeat_kind(1);
        vm.set_repeat_until(String::new());
        vm.set_sched_end_kind(1);
        set_sched_end_in(&mut vm, 2);
        vm.new_schedule();
        assert!(
            matches!(vm.message.as_deref(), Some(m) if m.contains("last date")),
            "the refusal names the last date, got {:?}",
            vm.message
        );
        assert!(!vm.confirm_needed(), "nothing waits to be sent");
        // An empty weekday set is refused too (R46).
        vm.set_repeat_kind(2);
        for d in 0..7 {
            vm.set_repeat_day(d, false);
        }
        vm.new_schedule();
        assert!(
            matches!(vm.message.as_deref(), Some(m) if m.contains("day of the week")),
            "got {:?}",
            vm.message
        );
        // An occurrence longer than 24 hours is refused (R46).
        vm.set_repeat_day(0, true);
        set_sched_end_in(&mut vm, 25);
        vm.new_schedule();
        assert!(
            matches!(vm.message.as_deref(), Some(m) if m.contains("24 hours")),
            "got {:?}",
            vm.message
        );
        assert!(!vm.confirm_needed(), "nothing waits to be sent");
        // A weekday repeat with a last date waits for the confirm (R19) and then goes out,
        // built exactly as model.rs defines Repeat (R46). The form's own "Ends at" holds it.
        set_sched_end_in(&mut vm, 2);
        vm.set_repeat_until("2030-06-15".to_string());
        for d in 0..5 {
            vm.set_repeat_day(d, true);
        }
        vm.new_schedule();
        assert_eq!(vm.confirm_text(), Some(CONFIRM_TEXT));
        vm.confirm();
        vm.refresh();
        assert_eq!(vm.state.schedules.len(), 1);
        let saved = &vm.state.schedules[0];
        match &saved.repeat {
            Some(Repeat::Weekdays { days, until }) => {
                assert_eq!(days, &[0, 1, 2, 3, 4]);
                assert!(*until > saved.start, "the last date is after the first day");
            }
            other => panic!("expected Repeat::Weekdays, got {other:?}"),
        }
        lockdown_core::schedule::validate(saved, true).expect("the core takes the same schedule");
        // The saved list says it in words; Monday to Friday reads as "Every weekday" (R46).
        let row = crate::backend::sched_row(
            saved,
            &vm.state.lists,
            &friendly,
            &friendly_date,
            false,
            now_millis(),
        );
        assert!(
            row.3.starts_with("Every weekday until "),
            "the weekday repeat reads in words, got {}",
            row.3
        );
        // A daily repeat names its last date too (R46).
        vm.set_repeat_kind(1);
        vm.new_schedule();
        vm.confirm();
        vm.refresh();
        let saved = &vm.state.schedules[1];
        assert!(matches!(&saved.repeat, Some(Repeat::Daily { .. })));
        let row = crate::backend::sched_row(
            saved,
            &vm.state.lists,
            &friendly,
            &friendly_date,
            false,
            now_millis(),
        );
        assert!(
            row.3.starts_with("Daily until "),
            "the daily repeat reads in words, got {}",
            row.3
        );
    }

    /// A backend whose pipe is down until the test turns it on: the R37 case.
    struct FailingBackend {
        pub alive: bool,
    }

    impl Backend for FailingBackend {
        fn call(&mut self, req: Request) -> BackendCall {
            if !self.alive {
                return Err(crate::backend::BackendError::Pipe(
                    "connection refused".into(),
                ));
            }
            match req {
                Request::GetStatus => Ok(Response::Status {
                    status: Box::new(Status {
                        state: State::default(),
                        trusted_now: None,
                        locked: false,
                        enforcing_ids: Vec::new(),
                        in_break_ids: Vec::new(),
                        time_ok: false,
                        tampered: false,
                        allowance: Vec::new(),
                        recent_blocked: Vec::new(),
                    }),
                }),
                _ => Ok(Response::Ok),
            }
        }

        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
    }

    #[test]
    fn r37_ui_survives_service_down() {
        let mut vm = AppVM::new(Box::new(FailingBackend { alive: false }), state_one_list());
        // The first poll fails: no crash, no panic, and the window shows the standing text (R37).
        vm.poll();
        assert_eq!(vm.service_message(), Some(SERVICE_DOWN_TEXT));
        assert!(vm.status.is_none(), "no status came back");
        // Two more 2 s polls fail the same way: the retry keeps the same single line.
        vm.poll();
        vm.poll();
        assert_eq!(vm.service_message(), Some(SERVICE_DOWN_TEXT));
        // The service comes back: the next poll reconnects and the text goes away (R37).
        vm.backend
            .as_any_mut()
            .downcast_mut::<FailingBackend>()
            .expect("the test backend")
            .alive = true;
        vm.poll();
        assert_eq!(vm.service_message(), None);
        assert!(vm.status.is_some(), "the status answered again");
        // A failing refresh after that (the pipe bends) goes back to the banner, not a crash.
        vm.backend
            .as_any_mut()
            .downcast_mut::<FailingBackend>()
            .expect("the test backend")
            .alive = false;
        vm.refresh();
        assert_eq!(vm.service_message(), Some(SERVICE_DOWN_TEXT));
    }

    #[test]
    fn r32_restart_sends_entry() {
        // The allow list enforces; its apps freeze (the other apps cannot run, R32).
        let state = State {
            lists: vec![AppList {
                id: "l1".into(),
                name: "Coding".into(),
                kind: ListKind::Allow,
                apps: vec![AppEntry {
                    path: "C:\\apps\\code.exe".into(),
                    name: "code.exe".into(),
                    original_filename: None,
                    product_name: None,
                    sha256: None,
                    size: None,
                    signer: None,
                }],
            }],
            ..State::default()
        };
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state);
        vm.refresh();
        assert!(
            vm.enforcing_apps.is_empty(),
            "no allow list enforces before a block"
        );
        vm.start_now();
        vm.confirm();
        vm.refresh();
        assert_eq!(
            vm.enforcing_apps.len(),
            1,
            "the enforcing allow list lists its apps"
        );
        assert_eq!(vm.enforcing_apps[0].0, "Code (Coding)");
        // The Restart button sends the exact entry (R32) and shows the reply in words.
        vm.restart_app(0);
        let fake = vm
            .backend
            .as_any_mut()
            .downcast_ref::<FakeBackend>()
            .expect("the fake backend");
        let sent = fake
            .sent
            .iter()
            .any(|req| matches!(req, Request::RestartApp { entry } if entry.path == "C:\\apps\\code.exe"));
        assert!(sent, "the request carried the app entry");
        assert_eq!(vm.message.as_deref(), Some("Restarted code.exe"));
        // An unknown row does nothing.
        vm.restart_app(9);
        assert_eq!(vm.message.as_deref(), Some("Restarted code.exe"));
    }

    #[test]
    fn r28_chrome_paths_add_remove_and_refusal() {
        // A path joins and leaves the allowed Chrome installs (R28): the fake keeps no rules.
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.refresh();
        vm.add_chrome(" /usr/bin/chrome ");
        vm.refresh();
        assert!(
            vm.state
                .settings
                .chrome_allowed
                .iter()
                .all(|c| c.path == "/usr/bin/chrome"),
            "the trimmed path joined, got {:?}",
            vm.state.settings.chrome_allowed
        );
        // The name of the entry is the file name, like an app entry (R43, R28).
        assert_eq!(vm.state.settings.chrome_allowed[0].name, "chrome");
        vm.remove_chrome(0);
        vm.refresh();
        assert!(
            vm.state.settings.chrome_allowed.is_empty(),
            "the removal went out and came back empty"
        );
        // A change the service refuses shows its error in words and changes nothing (R22,
        // R28): the fake refuses like a locked service.
        let mut locked_vm = AppVM::new(
            Box::new(FakeBackend {
                locked: true,
                refuse_changes: true,
                ..FakeBackend::default()
            }),
            State::default(),
        );
        locked_vm.refresh();
        assert!(locked_vm.locked(), "the status carries the locked flag");
        locked_vm.add_chrome("/usr/bin/chrome");
        assert_eq!(
            locked_vm.message.as_deref(),
            Some("a block is active or scheduled, so this is locked")
        );
        assert!(
            locked_vm.state.settings.chrome_allowed.is_empty(),
            "the refusal applied nothing"
        );
    }

    #[test]
    fn r35_tampered_banner_text() {
        // The tamper flag turns the banner on with its exact words (R35).
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                tampered: true,
                ..FakeBackend::default()
            }),
            State::default(),
        );
        vm.refresh();
        assert_eq!(vm.tampered_banner(), Some(TAMPERED_TEXT));
        assert!(TAMPERED_TEXT.contains("changed outside Lockdown"));
        assert!(TAMPERED_TEXT.contains("Only stricter changes are allowed"));
        assert!(TAMPERED_TEXT.ends_with("until every block ends."));
        // A checked state shows no banner.
        let mut plain = AppVM::new(Box::new(FakeBackend::default()), State::default());
        plain.refresh();
        assert_eq!(plain.tampered_banner(), None);
        // The locked banner lists what is locked now (R22), and no banner without the flag.
        let mut locked_vm = AppVM::new(
            Box::new(FakeBackend {
                locked: true,
                time_ok: true,
                ..FakeBackend::default()
            }),
            State::default(),
        );
        locked_vm.refresh();
        assert_eq!(locked_vm.locked_banner(), Some(LOCKED_TEXT));
        for word in ["quit", "uninstall", "protection off", "loosen"] {
            assert!(
                LOCKED_TEXT.contains(word),
                "the locked banner names {word}, got {LOCKED_TEXT}"
            );
        }
        assert_eq!(locked_vm.time_words(), "Trusted time is OK");
        assert_eq!(plain.locked_banner(), None);
        assert_eq!(plain.time_words(), "Waiting for trusted time");
        // The trusted time shows in IST (R13) once the service has one, in the friendly
        // words of its day (issue 3 of UX round 2).
        let (_, mo, d, wd, _) = ist::ist_parts(1_770_000_000_000);
        let st = State {
            last_trusted: Some(1_770_000_000_000),
            allowance_use: Vec::new(),
            ..State::default()
        };
        let mut shown = AppVM::new(
            Box::new(FakeBackend {
                time_ok: true,
                ..FakeBackend::default()
            }),
            st,
        );
        shown.refresh();
        let want = format!(
            "{} {d} {}",
            WEEKDAYS[wd as usize],
            MONTHS[(mo - 1) as usize]
        );
        assert!(
            friendly(1_770_000_000_000, 1_770_000_000_000 + 3 * DAY_MS, false).starts_with(&want),
            "the trusted time names its IST day {want}, got {}",
            friendly(1_770_000_000_000, 1_770_000_000_000 + 3 * DAY_MS, false)
        );
        assert_eq!(
            shown.status.as_ref().and_then(|s| s.trusted_now),
            Some(1_770_000_000_000)
        );
    }

    #[test]
    fn r50_start_bar_says_what_the_click_does() {
        // The Start bar says exactly what the click will do (R55): the end, big, how far off
        // it is, and the list with its kind. Text that cannot be a length promises no time.
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.set_start_list(0);
        vm.set_preset(60);
        assert_eq!(vm.start_list_line(), "Coding · Allow list");
        let big = vm.start_end_big();
        assert!(big.ends_with("AM") || big.ends_with("PM"), "got {big}");
        assert!(
            vm.start_end_caption().ends_with("1 hour"),
            "got {}",
            vm.start_end_caption()
        );
        // The 24-hour clock setting shows the same end in that clock (R13).
        vm.state.settings.use_24h = true;
        let big = vm.start_end_big();
        assert!(!big.contains('M') && big.contains(':'), "got {big}");
        // Bad fields say what to fix.
        vm.set_start_lasts_h("abc".to_string());
        assert_eq!(vm.start_end_big(), "--:--");
        assert_eq!(vm.start_end_caption(), "Pick when it ends");
        // Until restart is gone (owner, 23 Nov 2026): kind 2 is not a choice any more.
        vm.set_start_end_kind(2);
        assert_eq!(vm.start_end_kind, 1);
        // A break that does not fit (not shorter than the work span) reads as none.
        vm.set_breaks("5".to_string(), "5".to_string());
        vm.set_break_mode(1);
        assert_eq!(vm.breaks_line(), " Breaks: none.");
        vm.set_breaks("25".to_string(), "5".to_string());
        assert_eq!(vm.breaks_line(), " Breaks: 5 minutes after every 25.");
    }

    /// A state with one list and a trusted now, for the Start tab's end rows.
    fn state_one_list_trusted(now: Millis) -> State {
        State {
            lists: vec![AppList {
                id: "l1".into(),
                name: "Coding".into(),
                kind: ListKind::Allow,
                apps: Vec::new(),
            }],
            last_trusted: Some(now),
            allowance_use: Vec::new(),
            ..State::default()
        }
    }

    #[test]
    fn r21_until_restart_is_gone() {
        // Owner, 23 Nov 2026: a restart ended an Until-restart block, so it was too easy a
        // way out. Neither New block nor Schedules offers it; the old index picks a fixed end.
        let now = ist::from_ist(2026, 11, 19, 15, 0);
        let mut vm = AppVM::new(
            Box::new(FakeBackend::default()),
            state_one_list_trusted(now),
        );
        vm.refresh();
        vm.set_start_end_kind(2);
        assert_eq!(vm.start_end_kind, 1, "New block keeps a fixed end");
        vm.set_sched_end_kind(2);
        assert_eq!(vm.sched_end_kind, 1, "Schedules keeps a fixed end");
        vm.set_sched_end_kind(0);
        vm.new_schedule();
        let Some(sc) = vm.pending_schedule(now) else {
            panic!("the schedule waits for the confirm");
        };
        assert!(matches!(sc.end, EndRule::At { .. }), "got {:?}", sc.end);
        // With no trusted time a block from New block with an end time sends nothing (R26).
        let mut no_time = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        no_time.refresh();
        no_time.set_start_end_kind(1);
        no_time.start_now();
        assert_eq!(
            no_time.message.as_deref(),
            Some("Start now waits for the trusted time: none is known yet."),
        );
        assert!(!no_time.confirm_needed(), "nothing waits to be sent");
    }

    #[test]
    fn r21_start_now_ends_at_sends_schedule() {
        // Start now with the "Ends at" end (R21, R7; issue 1 of UX round 3): one
        // Change::AddSchedule that starts at the trusted now and ends at the chosen IST
        // date and time, after the same confirm (R19).
        let now = ist::from_ist(2026, 11, 19, 15, 0);
        let mut vm = AppVM::new(
            Box::new(FakeBackend::default()),
            state_one_list_trusted(now),
        );
        vm.refresh();
        vm.set_start_end_kind(1);
        vm.set_start_end_date("2026-11-19".to_string());
        vm.set_start_end_time("17:30".to_string());
        vm.start_now();
        assert_eq!(
            vm.confirm_text(),
            Some(CONFIRM_TEXT),
            "Start now still waits for the confirm"
        );
        vm.confirm();
        let sc = {
            let fake = vm
                .backend
                .as_any_mut()
                .downcast_ref::<FakeBackend>()
                .unwrap();
            let Some(Request::Change {
                change: Change::AddSchedule { schedule },
            }) = fake.sent.last()
            else {
                panic!("the send was one AddSchedule, got {:?}", fake.sent.last());
            };
            schedule.clone()
        };
        assert_eq!(sc.start, now, "the schedule starts at the trusted now");
        assert_eq!(
            sc.end,
            EndRule::At {
                end: ist::from_ist(2026, 11, 19, 17, 30)
            },
            "the block ends at the chosen IST instant (R7)"
        );
        lockdown_core::schedule::validate(&sc, true)
            .expect("the core accepts a start-now schedule");
        vm.refresh();
        assert_eq!(vm.state.schedules.len(), 1);
        // The summary follows the choice and repeats no zone: the tab already says
        // "Times are IST." (issues 1 and 4 of UX round 3).
        // A new window opens on No breaks; the Pomodoro choice adds its span to the line.
        assert_eq!(vm.breaks_line(), " Breaks: none.");
        vm.set_break_mode(1);
        assert_eq!(vm.breaks_line(), " Breaks: 5 minutes after every 25.");
        assert_eq!(vm.start_end_big(), "5:30 PM");
        // Bad end fields refuse and send nothing.
        vm.set_start_end_time("late".to_string());
        vm.start_now();
        assert!(
            matches!(vm.message.as_deref(), Some(m) if m.contains("HH:MM")),
            "got {:?}",
            vm.message
        );
        assert!(!vm.confirm_needed(), "nothing waits to be sent");
    }

    #[test]
    fn r21_start_now_lasts_sends_minutes() {
        // The Start tab's "Lasts" (issue 1 of UX round 3): the hours and minutes send one
        // Change::StartNow { minutes }, counted in full, after the same confirm (R19).
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.refresh();
        vm.set_start_lasts_h("1".to_string());
        vm.set_start_lasts_m("30".to_string());
        vm.start_now();
        assert_eq!(
            vm.confirm_text(),
            Some(CONFIRM_TEXT),
            "Start now still waits for the confirm"
        );
        vm.confirm();
        let fake = vm
            .backend
            .as_any_mut()
            .downcast_ref::<FakeBackend>()
            .unwrap();
        let Some(Request::Change {
            change: Change::StartNow { minutes, .. },
        }) = fake.sent.last()
        else {
            panic!("the send was one StartNow, got {:?}", fake.sent.last());
        };
        assert_eq!(*minutes, 90, "one hour and thirty minutes count as 90");
        // Hours and minutes that give no length refuse and send nothing.
        let mut empty = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        empty.refresh();
        empty.set_start_lasts_h(String::new());
        empty.start_now();
        assert!(
            matches!(empty.message.as_deref(), Some(m) if m.contains("hours and minutes")),
            "got {:?}",
            empty.message
        );
        assert!(!empty.confirm_needed(), "nothing waits to be sent");
    }

    #[test]
    fn r46_schedule_summary_text() {
        // The summary of the Schedules form names its own list, its repeat, its own start
        // and end, and breaks, in the round-2 words (issue 1), from the fields the save
        // would use. The clock is frozen, so the day words are exact (R13).
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        let now = ist::from_ist(2026, 11, 19, 8, 30);
        vm.set_sched_date("2026-11-19".to_string());
        vm.set_sched_time("09:00".to_string());
        vm.set_sched_end_kind(1);
        vm.set_sched_end_date("2026-11-19".to_string());
        vm.set_sched_end_time("13:00".to_string());
        vm.set_repeat_kind(2);
        vm.set_repeat_until("2026-12-17".to_string());
        vm.set_sched_breaks("25".to_string(), "5".to_string());
        assert_eq!(
            vm.schedule_summary_at(now),
            "Blocks the apps in Coding every weekday, 9:00 AM to 1:00 PM IST, until Thu 17 Dec. Breaks: 5 minutes after every 25."
        );
        // The 24-hour clock keeps the shape (R13).
        vm.state.settings.use_24h = true;
        assert_eq!(
            vm.schedule_summary_at(now),
            "Blocks the apps in Coding every weekday, 09:00 to 13:00 IST, until Thu 17 Dec. Breaks: 5 minutes after every 25."
        );
        vm.state.settings.use_24h = false;
        // A once schedule names its day; today reads as "today".
        vm.set_repeat_kind(0);
        assert_eq!(
            vm.schedule_summary_at(now),
            "Blocks the apps in Coding today, 9:00 AM to 1:00 PM IST. Breaks: 5 minutes after every 25."
        );
        // "Lasts" builds the end from hours and minutes from the start: 4 h 0 min after
        // 9:00 AM ends at 1:00 PM, like the "Ends at" pick above.
        vm.set_sched_end_kind(0);
        vm.set_sched_lasts_h("4".to_string());
        vm.set_sched_lasts_m("0".to_string());
        assert_eq!(
            vm.schedule_summary_at(now),
            "Blocks the apps in Coding today, 9:00 AM to 1:00 PM IST. Breaks: 5 minutes after every 25."
        );
        // A start on another day names the short date, and the year joins it in another
        // year (issue 3).
        vm.set_sched_date("2026-12-17".to_string());
        vm.set_sched_end_kind(1);
        vm.set_sched_end_date("2026-12-17".to_string());
        vm.set_sched_end_time("13:00".to_string());
        assert!(
            vm.schedule_summary_at(now)
                .starts_with("Blocks the apps in Coding on Thu 17 Dec, 9:00 AM to 1:00 PM IST."),
            "got {}",
            vm.schedule_summary_at(now)
        );
        // Until restart is gone (owner, 23 Nov 2026): the summary never offers it.
        vm.set_repeat_kind(1);
        vm.set_sched_end_kind(2);
        assert!(!vm.schedule_summary_at(now).contains("restart"));
        // A repeat with a last date in another year shows the year on it.
        vm.set_sched_end_kind(1);
        vm.set_sched_end_date("2026-11-19".to_string());
        vm.set_sched_end_time("10:00".to_string());
        vm.set_repeat_until("2027-03-08".to_string());
        assert!(
            vm.schedule_summary_at(now)
                .ends_with("until Mon 8 Mar 2027. Breaks: 5 minutes after every 25."),
            "got {}",
            vm.schedule_summary_at(now)
        );
        // A missing last date reads as the fix, and a missing start says what to give.
        vm.set_repeat_until(String::new());
        assert!(
            vm.schedule_summary_at(now)
                .contains("the repeat needs a last date"),
            "got {}",
            vm.schedule_summary_at(now)
        );
        vm.set_sched_date(String::new());
        assert!(
            vm.schedule_summary_at(now)
                .starts_with("The schedule needs a start:"),
            "got {}",
            vm.schedule_summary_at(now)
        );
    }

    #[test]
    fn r43_add_exe_path_stores_the_file_sha256() {
        // RT4W-03: a path typed into the lists tab gets the same identity as the recent-apps
        // flow — the name and the SHA-256 of the file (R43) — so a renamed copy still matches.
        let file = std::env::temp_dir().join(format!("lockdown-rtf7-{}.exe", std::process::id()));
        std::fs::write(&file, b"hello").expect("the temp exe file writes");
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.add_exe_path(&file.to_string_lossy());
        let added = vm
            .state
            .lists
            .first()
            .and_then(|l| l.apps.last())
            .expect("the typed path joined the list");
        assert_eq!(
            Some(added.name.as_str()),
            file.file_name().and_then(|n| n.to_str())
        );
        assert_eq!(
            added.sha256.as_deref(),
            Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"),
            "the stored sha256 is the file's hash"
        );
        std::fs::remove_file(&file).ok();
        // A path the helper cannot read adds nothing and says why (R34).
        vm.add_exe_path("C:/no/such/file/lockdown-missing.exe");
        assert_eq!(vm.state.lists[0].apps.len(), 1, "nothing joined");
        let note = vm.message.clone().expect("the message says why");
        assert!(note.starts_with("Cannot read that file: "), "got {note}");
    }

    /// A fake that answers a trusted now, for the tests that need one.
    fn vm_with_time(mut state: State) -> AppVM {
        state.last_trusted = Some(ist::from_ist(2026, 11, 19, 15, 0));
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                time_ok: true,
                ..Default::default()
            }),
            state,
        );
        vm.refresh();
        vm
    }

    fn last_sent(vm: &mut AppVM) -> Option<Request> {
        let fake = vm.backend.as_any_mut().downcast_ref::<FakeBackend>()?;
        fake.sent.last().cloned()
    }

    #[test]
    fn ux_break_modes_shape_the_start() {
        // No breaks: a timer start stays one StartNow.
        let mut vm = vm_with_time(state_one_list());
        assert_eq!(vm.break_mode, 0, "a new window opens on No breaks");
        vm.set_preset(30);
        vm.start_now();
        vm.confirm();
        assert!(matches!(
            last_sent(&mut vm),
            Some(Request::Change {
                change: Change::StartNow { minutes: 30, .. }
            })
        ));

        // Pomodoro: the same timer goes out as a schedule that carries the breaks.
        let mut vm = vm_with_time(state_one_list());
        vm.set_breaks("25".into(), "5".into());
        vm.set_preset(60);
        assert!(vm.trusted_now().is_some(), "the fake answers a trusted now");
        vm.start_now();
        vm.confirm();
        let Some(Request::Change {
            change: Change::AddSchedule { schedule },
        }) = last_sent(&mut vm)
        else {
            panic!("Pomodoro sends AddSchedule");
        };
        assert_eq!(
            schedule.breaks.map(|b| (b.work_min, b.break_min)),
            Some((25, 5))
        );
        assert_eq!(schedule.allowance_min, None);
        let EndRule::At { end } = schedule.end else {
            panic!("a timer end")
        };
        assert_eq!(end - schedule.start, 60 * 60_000);

        // Allowance: the schedule carries the free minutes and no breaks.
        let mut vm = vm_with_time(state_one_list());
        vm.set_allowance_min("15".into());
        vm.set_preset(120);
        vm.start_now();
        vm.confirm();
        let Some(Request::Change {
            change: Change::AddSchedule { schedule },
        }) = last_sent(&mut vm)
        else {
            panic!("Allowance sends AddSchedule");
        };
        assert_eq!(schedule.allowance_min, Some(15));
        assert!(schedule.breaks.is_none());
        lockdown_core::schedule::validate(&schedule, true).expect("the core accepts it");

        // A bad allowance sends nothing and says why.
        let mut vm = vm_with_time(state_one_list());
        vm.set_allowance_min("0".into());
        vm.start_now();
        assert!(!vm.confirm_needed());
        assert!(matches!(vm.message.as_deref(), Some(m) if m.contains("1 to 1440")));
    }

    #[test]
    fn ux_new_schedule_follows_the_break_mode() {
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.set_sched_end_kind(0);
        vm.new_schedule();
        let Some(Request::Change {
            change: Change::AddSchedule { schedule },
        }) = vm.pending.clone()
        else {
            panic!("the schedule waits for the confirm");
        };
        assert!(schedule.breaks.is_none(), "No breaks saves no breaks");
        vm.cancel();
        // The Schedules form's own Allowance (owner, 23 Nov 2026), not New block's.
        vm.set_sched_allowance_min("20".into());
        vm.new_schedule();
        let Some(Request::Change {
            change: Change::AddSchedule { schedule },
        }) = vm.pending.clone()
        else {
            panic!("the schedule waits for the confirm");
        };
        assert_eq!(schedule.allowance_min, Some(20));
    }

    #[test]
    fn ux_presets_and_words() {
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.set_start_end_kind(1);
        vm.set_preset(90);
        assert_eq!(vm.start_end_kind, 0, "a preset picks the timer");
        assert_eq!(
            (vm.start_lasts_h.as_str(), vm.start_lasts_m.as_str()),
            ("1", "30")
        );
        assert_eq!(vm.preset_minutes(), 90);
        assert_eq!(length_words(5), "5 min");
        assert_eq!(length_words(60), "1 hour");
        assert_eq!(length_words(150), "2 h 30 min");
        assert_eq!(length_words(1440), "1 day");
        assert_eq!(app_label("notepad.exe"), "Notepad");
        assert_eq!(app_label("steam"), "Steam");
        assert_eq!(allowance_left_words(0), "used up");
        assert_eq!(allowance_left_words(30_500), "31 s left");
        assert_eq!(allowance_left_words(600_000), "10 min left");
    }

    #[test]
    fn ux_list_edits() {
        let mut state = state_one_list();
        state.lists[0].apps = vec![
            AppEntry {
                path: "/opt/a".into(),
                name: "a".into(),
                original_filename: None,
                product_name: Some("Alpha App".into()),
                sha256: None,
                size: None,
                signer: None,
            },
            AppEntry {
                path: "/opt/b".into(),
                name: "b.exe".into(),
                original_filename: None,
                product_name: None,
                sha256: None,
                size: None,
                signer: None,
            },
        ];
        assert_eq!(entry_label(&state.lists[0].apps[0]), "Alpha App");
        assert_eq!(entry_label(&state.lists[0].apps[1]), "B");
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state);
        vm.refresh();
        vm.remove_app(1);
        let apps: Vec<String> = vm.state.lists[0]
            .apps
            .iter()
            .map(|a| a.path.clone())
            .collect();
        assert_eq!(
            apps,
            vec!["/opt/a".to_string()],
            "row 1 leaves, row 0 stays"
        );
        vm.rename_list("Deep work");
        assert_eq!(vm.state.lists[0].name, "Deep work");
        vm.rename_list("   ");
        assert_eq!(
            vm.state.lists[0].name, "Deep work",
            "an empty name changes nothing"
        );
        // Owner, 24 Nov 2026: one list only. A second list is refused and nothing is sent.
        vm.new_list("Games");
        assert_eq!(vm.state.lists.len(), 1);
        assert_eq!(
            vm.message.as_deref(),
            Some("Lockdown has one list, and it is an allow list. Edit that list on Lists.")
        );
        vm.message = None;
        // An unknown bare name adds nothing and says so.
        vm.add_by_name("no-such-app-xyz");
        assert!(matches!(vm.message.as_deref(), Some(m) if m.contains("cannot find")));
        assert_eq!(vm.state.lists[0].apps.len(), 1);
    }

    #[test]
    fn ux_allowance_buttons() {
        let now = ist::from_ist(2026, 11, 19, 15, 0);
        let mut state = state_one_list_trusted(now);
        state.schedules.push(Schedule {
            id: "s1".into(),
            list_id: "l1".into(),
            start: now - 60_000,
            end: EndRule::At {
                end: now + 3_600_000,
            },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: Some(10),
            intention: None,
        });
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                now: Some(now),
                time_ok: true,
                ..Default::default()
            }),
            state,
        );
        vm.refresh();
        let rows = vm.allowance_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "Coding");
        assert_eq!(rows[0].1, "10 min left");
        assert!(!rows[0].2 && rows[0].3, "not running, can start");
        vm.start_allowance(0);
        assert!(matches!(
            last_sent(&mut vm),
            Some(Request::GetStatus) | Some(Request::Recent)
        ));
        let rows = vm.allowance_rows();
        assert!(rows[0].2, "the piece runs");
        assert!(
            vm.status.as_ref().unwrap().enforcing_ids.is_empty(),
            "the block pauses"
        );
        vm.stop_allowance(0);
        let rows = vm.allowance_rows();
        assert!(!rows[0].2, "the piece ended");
        assert_eq!(
            vm.status.as_ref().unwrap().enforcing_ids,
            vec!["s1".to_string()]
        );
    }

    #[test]
    fn ux_a_start_opens_the_status_tab() {
        // Test mode: no confirm, the Status tab opens once the service takes it.
        let mut vm = vm_with_time(state_one_list());
        vm.tab = Tab::Start;
        vm.start_test(5);
        assert_eq!(vm.tab, Tab::Status);

        // A real block: the tab stays until the confirm, then Status opens.
        let mut vm = vm_with_time(state_one_list());
        vm.tab = Tab::Start;
        vm.set_preset(5);
        vm.start_now();
        assert_eq!(vm.tab, Tab::Start, "nothing moves before the confirm");
        vm.confirm();
        assert_eq!(vm.tab, Tab::Status);

        // With an allowance the start is a schedule from now; it opens Status too.
        let mut vm = vm_with_time(state_one_list());
        vm.tab = Tab::Start;
        vm.set_preset(5);
        vm.set_allowance_min("1".into());
        vm.start_now();
        vm.confirm();
        assert_eq!(vm.tab, Tab::Status);
        vm.refresh();
        assert_eq!(vm.state.schedules[0].allowance_min, Some(1));

        // A cancelled confirm sends nothing and stays.
        let mut vm = vm_with_time(state_one_list());
        vm.tab = Tab::Start;
        vm.start_now();
        vm.cancel();
        assert_eq!(vm.tab, Tab::Start);
    }

    #[test]
    fn ux_a_refused_start_stays_and_says_why() {
        let mut vm = vm_with_time(state_one_list());
        vm.tab = Tab::Start;
        {
            let fake = vm
                .backend
                .as_any_mut()
                .downcast_mut::<FakeBackend>()
                .unwrap();
            fake.refuse_changes = true;
        }
        vm.set_preset(5);
        vm.start_now();
        vm.confirm();
        assert_eq!(vm.tab, Tab::Start, "a refused start does not open Status");
        assert_eq!(
            vm.message.as_deref(),
            Some("a block is active or scheduled, so this is locked")
        );
    }

    #[test]
    fn ux_start_opens_on_the_list_used_last() {
        let mut state = state_one_list();
        let mut second = state.lists[0].clone();
        second.id = "l2".into();
        second.name = "Games".into();
        state.lists.push(second);
        state.schedules.push(Schedule {
            id: "s9".into(),
            list_id: "l2".into(),
            start: 1_000,
            end: EndRule::At { end: 2_000 },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        });
        let vm = AppVM::new(Box::new(FakeBackend::default()), state.clone());
        assert_eq!(vm.start_index, 1);
        assert_eq!(vm.list_index, 1);
        // The window opens with an empty state and reads the real one after.
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), State::default());
        vm.backend
            .as_any_mut()
            .downcast_mut::<FakeBackend>()
            .unwrap()
            .state = state;
        vm.refresh();
        assert_eq!(vm.start_index, 0, "nothing known before the first read");
        vm.follow_last_block();
        assert_eq!(vm.start_index, 1);
        assert_eq!(vm.break_mode, 0);
        let vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        assert_eq!(vm.start_index, 0, "no block yet: the first list");
    }

    #[test]
    fn ux_recently_blocked_shows_one_row_per_app() {
        let mut vm = vm_with_time(state_one_list());
        let row = |name: &str, path: &str, at| lockdown_core::ipc::BlockedApp {
            name: name.into(),
            path: path.into(),
            at,
        };
        {
            let fake = vm
                .backend
                .as_any_mut()
                .downcast_mut::<FakeBackend>()
                .unwrap();
            fake.blocked = vec![
                row("Notepad.exe", "C:/n/Notepad.exe", 3_000),
                row("Notepad.exe", "C:/n/Notepad.exe", 2_000),
                row("game.exe", "C:/g/game.exe", 1_500),
                row("Notepad.exe", "C:/n/Notepad.exe", 1_000),
            ];
        }
        vm.refresh();
        let rows = vm.blocked_rows();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "Notepad");
        assert_eq!(rows[1].0, "Game");
    }

    #[test]
    fn ux_windows_tools_read_by_their_known_names() {
        assert_eq!(app_label("SystemSettings.exe"), "Windows Settings");
        assert_eq!(app_label("taskmgr.exe"), "Task Manager");
        assert_eq!(app_label("notepad.exe"), "Notepad");
    }

    #[test]
    fn ux_repeated_notices_count_up_on_one_row() {
        let mut vm = vm_with_time(state_one_list());
        vm.push_notice("Notepad blocked".into());
        vm.push_notice("Notepad blocked".into());
        vm.push_notice("Notepad blocked".into());
        vm.push_notice("Block ended: Coding".into());
        let rows = vm.notice_rows();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "Block ended: Coding", "newest first");
        assert_eq!(rows[1].0, "Notepad blocked (3 times)");
        assert!(!rows[1].1.is_empty(), "each row has its time");
    }

    #[test]
    fn ux_one_free_minute_reads_singular() {
        let mut vm = vm_with_time(state_one_list());
        vm.set_allowance_min("1".into());
        assert!(vm.breaks_line().contains("1 free minute to use"));
        vm.set_allowance_min("15".into());
        assert!(vm.breaks_line().contains("15 free minutes to use"));
    }

    #[test]
    fn ux_end_test_cancels_running_tests_only() {
        let mut vm = vm_with_time(state_one_list());
        vm.start_test(5);
        assert_eq!(vm.state.schedules.len(), 1);
        assert!(vm.state.schedules[0].test_mode);
        let id = vm.state.schedules[0].id.clone();
        vm.end_test(id.clone());
        assert!(vm.state.schedules[0].cancelled, "the test block ended");
        let cancels = vm
            .backend_fake()
            .sent
            .iter()
            .filter(|r| {
                matches!(
                    r,
                    Request::Change {
                        change: Change::CancelTest { .. }
                    }
                )
            })
            .count();
        assert_eq!(cancels, 1);
        // A second press sends nothing: the test has already ended.
        vm.end_test(id);
        let cancels = vm
            .backend_fake()
            .sent
            .iter()
            .filter(|r| {
                matches!(
                    r,
                    Request::Change {
                        change: Change::CancelTest { .. }
                    }
                )
            })
            .count();
        assert_eq!(cancels, 1, "only a running test can be ended");
    }

    fn sent_lists(vm: &mut AppVM) -> Vec<AppList> {
        let fake = vm
            .backend
            .as_any_mut()
            .downcast_ref::<FakeBackend>()
            .unwrap();
        fake.sent
            .iter()
            .filter_map(|r| match r {
                Request::Change {
                    change: Change::UpdateList { list },
                } => Some(list.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn ux_add_apps_ticks_installed_apps_and_saves_them_in_one_change() {
        let dir = tempfile::tempdir().unwrap();
        let file = |n: &str| {
            let p = dir.path().join(n);
            std::fs::write(&p, n.as_bytes()).unwrap();
            p.to_string_lossy().into_owned()
        };
        let (t3, steam, chrome) = (file("T3 Code.exe"), file("steam.exe"), file("chrome.exe"));
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.installed = Some(vec![
            FoundApp {
                name: "Google Chrome".into(),
                path: chrome.clone(),
                icon: None,
            },
            FoundApp {
                name: "Steam".into(),
                path: steam.clone(),
                icon: None,
            },
            FoundApp {
                name: "T3 Code".into(),
                path: t3.clone(),
                icon: None,
            },
        ]);
        vm.open_picker();
        assert!(vm.picker_open);
        assert_eq!(vm.picker_rows().len(), 3);
        // The search finds T3 Code by part of its name, in any case.
        vm.set_picker_query("t3".into());
        let rows = vm.picker_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "T3 Code");
        vm.toggle_pick(0);
        assert!(vm.picker_rows()[0].ticked);
        // A tick stays while the search changes.
        vm.set_picker_query(String::new());
        vm.toggle_pick(1);
        assert_eq!(vm.picker_ticked.len(), 2);
        vm.add_picked();
        assert!(!vm.picker_open);
        let sent = sent_lists(&mut vm);
        assert_eq!(sent.len(), 1, "one change for all the ticked apps");
        let paths: Vec<&str> = sent[0].apps.iter().map(|a| a.path.as_str()).collect();
        assert_eq!(paths, vec![t3.as_str(), steam.as_str()]);
        assert!(sent[0].apps.iter().all(|a| a.sha256.is_some()));
        assert_eq!(vm.message.as_deref(), Some("Added 2 apps"));
    }

    #[test]
    fn ux_add_apps_marks_the_apps_already_on_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("game.exe");
        std::fs::write(&p, b"game").unwrap();
        let path = p.to_string_lossy().into_owned();
        let mut state = state_one_list();
        state.lists[0]
            .apps
            .push(lockdown_client::app_entry(&path).unwrap());
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state);
        vm.installed = Some(vec![FoundApp {
            name: "Game".into(),
            path,
            icon: None,
        }]);
        vm.open_picker();
        assert!(vm.picker_rows()[0].on_list);
        // Ticking it does nothing, and Add with no tick says what to do and sends nothing.
        vm.toggle_pick(0);
        assert!(vm.picker_ticked.is_empty());
        vm.add_picked();
        assert_eq!(vm.message.as_deref(), Some("Tick the apps to add first"));
        assert!(sent_lists(&mut vm).is_empty());
        assert!(vm.picker_open, "the picker stays open to tick an app");
    }

    #[test]
    fn ux_add_apps_needs_a_list_and_waits_for_the_scan() {
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), State::default());
        vm.open_picker();
        assert!(!vm.picker_open);
        assert_eq!(vm.message.as_deref(), Some("Make a list first"));
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.open_picker();
        assert!(vm.picker_open);
        assert!(vm.installed.is_none());
        assert!(vm.picker_rows().is_empty(), "no rows until the scan ends");
    }

    #[test]
    fn ux_the_block_page_list_is_the_list_add_apps_changes() {
        let mut state = state_one_list();
        let mut second = state.lists[0].clone();
        second.id = "l2".into();
        second.name = "Games".into();
        state.lists.push(second);
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state);
        vm.set_start_list(1);
        assert_eq!(vm.selected_list().map(|l| l.name.as_str()), Some("Games"));
    }

    /// Two lists, for the tests of the Schedules form's own list picker.
    fn state_two_lists() -> State {
        let mut state = state_one_list();
        let mut second = state.lists[0].clone();
        second.id = "l2".into();
        second.name = "Games".into();
        state.lists.push(second);
        state
    }

    #[test]
    fn ux_the_schedules_list_pick_stays_over_polls() {
        // The Schedules form's own list pick reaches the view-model (ui-lists finding 1),
        // so the 2 s poll writes the same index back; a stale past-the-end index clamps
        // like the Lists and Start picks, so the summary line and Save name one list.
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_two_lists());
        vm.set_schedule_list_index(1);
        assert_eq!(vm.schedule_list_index, 1);
        vm.refresh(); // the poll's sync
        assert_eq!(
            vm.schedule_list_index, 1,
            "a poll keeps the picked list (it is not reset to 0)"
        );
        assert!(
            vm.schedule_summary_text().contains("Games"),
            "the summary names the picked list, got {}",
            vm.schedule_summary_text()
        );
        vm.new_schedule();
        let Some(Request::Change {
            change: Change::AddSchedule { schedule },
        }) = vm.pending.clone()
        else {
            panic!("the picked list would be scheduled");
        };
        assert_eq!(schedule.list_id, "l2", "Save schedules the picked list");
        vm.cancel();
        // Lists went away: the index clamps to the last list, never past the end.
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_two_lists());
        vm.schedule_list_index = 5;
        vm.refresh();
        assert_eq!(
            vm.schedule_list_index, 1,
            "a stale index clamps to the last list"
        );
    }

    #[test]
    fn ux_two_schedules_of_one_start_save_both() {
        // Two schedules may share one start (R17: overlap must work), so the id cannot be
        // the start alone (ui-lists finding 2): the list joins the id, and a same-list
        // repeat of one start gets a counter.
        let mut vm = vm_with_time(state_two_lists());
        vm.set_sched_date("2026-11-20".into());
        vm.set_sched_time("09:00".into());
        vm.set_sched_end_kind(1);
        vm.set_sched_end_date("2026-11-20".into());
        vm.set_sched_end_time("13:00".into());
        vm.new_schedule();
        let id_of = |vm: &AppVM| -> String {
            let Some(Request::Change {
                change: Change::AddSchedule { schedule },
            }) = vm.pending.clone()
            else {
                panic!("the schedule waits for the confirm");
            };
            schedule.id.clone()
        };
        let first = id_of(&vm);
        vm.confirm();
        vm.refresh();
        // Another list, the same start: both save; the ids differ.
        vm.set_schedule_list_index(1);
        vm.new_schedule();
        let second = id_of(&vm);
        vm.confirm();
        vm.refresh();
        // The same list and the same start again: a counter makes it unique.
        vm.set_schedule_list_index(0);
        vm.new_schedule();
        let third = id_of(&vm);
        let ids = [first.clone(), second.clone(), third.clone()];
        for (i, a) in ids.iter().enumerate() {
            for b in ids.iter().skip(i + 1) {
                assert_ne!(a, b, "every schedule id is unique");
            }
        }
        assert!(first.starts_with("sch-"), "the first id stays a sch- id");
        assert!(
            second.contains("-l2"),
            "the id names its list, got {second}"
        );
        assert_ne!(third, first, "the same list and start still give a new id");
        vm.confirm();
        vm.refresh();
        assert_eq!(
            vm.state.schedules.len(),
            3,
            "all three schedules hold a start no other rule refuses"
        );
    }

    #[test]
    fn ux_one_file_joins_the_list_once() {
        // Add by path and Add of a recent app skip a file the list already holds (ui-lists
        // finding 3): no duplicate rows, and Remove takes every same-path copy (an
        // imported list may hold them) with the same case-insensitive compare.
        let file = std::env::temp_dir().join(format!("lockdown-dup-{}.exe", std::process::id()));
        std::fs::write(&file, b"one").expect("the temp exe file writes");
        let path = file.to_string_lossy().into_owned();
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.add_exe_path(&path);
        vm.refresh();
        assert_eq!(vm.state.lists[0].apps.len(), 1);
        vm.add_exe_path(&path);
        assert_eq!(
            vm.state.lists[0].apps.len(),
            1,
            "the same path twice adds no second entry"
        );
        assert_eq!(
            vm.message.as_deref(),
            Some("That app is already on the list")
        );
        std::fs::remove_file(&file).ok();
        // The recent-apps flow skips it too.
        let mut state = state_one_list();
        state.recent = vec![AppEntry {
            path: "/opt/only.exe".into(),
            name: "only.exe".into(),
            original_filename: None,
            product_name: None,
            sha256: None,
            size: None,
            signer: None,
        }];
        state.lists[0].apps.push(state.recent[0].clone());
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state);
        vm.refresh();
        vm.add_recent_app();
        assert_eq!(
            vm.state.lists[0].apps.len(),
            1,
            "a recent app already on the list adds no second entry"
        );
        assert_eq!(
            vm.message.as_deref(),
            Some("That app is already on the list")
        );
        // Remove takes every same-path copy of a list that somehow holds two.
        let mut state = state_one_list();
        let dup = AppEntry {
            path: "/opt/only.exe".into(),
            name: "only.exe".into(),
            original_filename: None,
            product_name: None,
            sha256: None,
            size: None,
            signer: None,
        };
        state.lists[0].apps = vec![dup.clone(), dup];
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state);
        vm.refresh();
        vm.remove_app(0);
        assert!(
            vm.state.lists[0].apps.is_empty(),
            "one Remove takes every copy of the file"
        );
    }

    #[test]
    fn ux_delete_waits_only_for_the_list_a_block_uses() {
        // The Delete button follows the service's one rule (lock.rs DeleteList): the chosen
        // list in use waits; an unused list deletes while another list's block runs
        // (ui-lists finding 5).
        let now = ist::from_ist(2026, 11, 19, 15, 0);
        let mut state = state_two_lists();
        state.last_trusted = Some(now);
        state.allowance_use = Vec::new();
        state.schedules.push(Schedule {
            id: "s1".into(),
            list_id: "l1".into(),
            start: now - 60_000,
            end: EndRule::At {
                end: now + 3_600_000,
            },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        });
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                locked: true,
                time_ok: true,
                ..Default::default()
            }),
            state,
        );
        vm.refresh();
        assert!(vm.locked(), "a block holds");
        assert!(
            vm.chosen_list_in_use(),
            "the Coding block uses the chosen list"
        );
        vm.pick_list(1);
        assert!(
            !vm.chosen_list_in_use(),
            "Games is free while Coding's block runs"
        );
        // An ended schedule leaves the list deletable too.
        let now2 = now + 2 * 3_600_000;
        let mut ended = state_two_lists();
        ended.last_trusted = Some(now2);
        ended.schedules.push(Schedule {
            id: "old".into(),
            list_id: "l1".into(),
            start: now2 - 2 * 3_600_000,
            end: EndRule::At { end: now2 - 60_000 },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        });
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                time_ok: true,
                ..Default::default()
            }),
            ended,
        );
        vm.refresh();
        assert!(!vm.chosen_list_in_use(), "an ended schedule frees the list");
    }

    #[test]
    fn ux_a_past_end_never_opens_the_confirm() {
        // The end is not after the start: the message shows at once and the confirm of
        // R19 never opens over it, on New block and on Schedules (ui-lists finding 8).
        let mut vm = vm_with_time(state_one_list());
        assert_eq!(
            vm.trusted_now(),
            Some(ist::from_ist(2026, 11, 19, 15, 0)),
            "the block would start at the trusted now"
        );
        vm.set_start_end_kind(1);
        vm.set_start_end_date("2026-11-19".into());
        vm.set_start_end_time("14:00".into()); // one hour before now
        vm.start_now();
        assert_eq!(
            vm.message.as_deref(),
            Some(END_NOT_AFTER_START),
            "the refusal shows at once"
        );
        assert!(
            !vm.confirm_needed(),
            "no confirm over a block that cannot run"
        );
        assert!(
            matches!(
                last_sent(&mut vm),
                None | Some(Request::GetStatus) | Some(Request::Recent)
            ),
            "no change waits"
        );
        // The Schedules form: an end before its own start.
        let mut vm = vm_with_time(state_one_list());
        vm.set_sched_date("2026-11-20".into());
        vm.set_sched_time("09:00".into());
        vm.set_sched_end_kind(1);
        vm.set_sched_end_date("2026-11-20".into());
        vm.set_sched_end_time("08:00".into());
        vm.new_schedule();
        assert_eq!(vm.message.as_deref(), Some(END_NOT_AFTER_START));
        assert!(!vm.confirm_needed());
        // One that does fit still waits for the confirm (R19 holds).
        vm.dismiss_message();
        vm.set_sched_end_time("13:00".into());
        vm.new_schedule();
        assert_eq!(vm.message, None);
        assert!(vm.confirm_needed());
        vm.cancel();
    }

    #[test]
    fn owner_schedule_for_tomorrow_closes_nothing_now() {
        // Owner's report, 23 Nov 2026: a schedule saved for tomorrow said "Open now and will
        // close: Google Chrome. Save your work first." Nothing closes until it starts.
        let now = ist::from_ist(2026, 11, 23, 22, 12);
        let state = State {
            lists: vec![AppList {
                id: "l1".into(),
                name: "Coding".into(),
                kind: ListKind::Allow,
                apps: Vec::new(),
            }],
            last_trusted: Some(now),
            ..State::default()
        };
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                now: Some(now),
                time_ok: true,
                ..Default::default()
            }),
            state,
        );
        vm.refresh();
        vm.running_apps = vec![FoundApp {
            name: "Google Chrome".into(),
            path: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
            icon: None,
        }];
        vm.set_sched_date("2026-11-24".into());
        vm.set_sched_time("09:00".into());
        vm.set_sched_end_kind(1);
        vm.set_sched_end_date("2026-11-24".into());
        vm.set_sched_end_time("13:00".into());
        vm.set_sched_allowance_min("60".into());
        vm.new_schedule();
        assert!(vm.confirm_needed(), "{:?}", vm.message);
        assert_eq!(vm.confirm_will_close_line(), "");
        assert_eq!(
            vm.confirm_also_line(),
            "When it starts: every other app closes."
        );
        let (title, _, _) = vm.confirm_lines();
        assert_eq!(title, "Lock tomorrow 9:00 AM to 1:00 PM?");
        vm.cancel();
        // The same list started now still names the open app.
        vm.set_preset(60);
        vm.start_now();
        assert!(vm.confirm_needed());
        assert!(
            vm.confirm_will_close_line().contains("Google Chrome"),
            "got {}",
            vm.confirm_will_close_line()
        );
    }

    #[test]
    fn owner_allowance_is_at_most_one_free_to_three_locked() {
        // Owner, 23 Nov 2026: "4 hours block 1 hour allowance". A 4-hour schedule takes
        // 60 free minutes, not 61, and a 4-hour block from New block takes 60, not 180.
        let mut vm = vm_with_time(state_one_list());
        vm.set_sched_end_kind(0);
        vm.set_sched_lasts_h("4".into());
        vm.set_sched_lasts_m("0".into());
        vm.set_sched_allowance_min("61".into());
        assert!(
            vm.schedule_summary_text()
                .contains("at most 60 free minutes"),
            "got {}",
            vm.schedule_summary_text()
        );
        vm.new_schedule();
        assert!(!vm.confirm_needed());
        assert_eq!(
            vm.message.as_deref(),
            Some("This block lasts 4 hours, so it allows at most 60 free minutes (1 free to 3 locked).")
        );
        vm.set_sched_allowance_min("60".into());
        vm.new_schedule();
        let sc = vm.pending_schedule(0).expect("60 fits a 4-hour block");
        assert_eq!(sc.allowance_min, Some(60));
        lockdown_core::schedule::validate(&sc, true).expect("the core accepts it");
        vm.cancel();

        let mut vm = vm_with_time(state_one_list());
        vm.set_preset(240);
        vm.set_allowance_min("180".into());
        vm.start_now();
        assert!(!vm.confirm_needed());
        assert!(
            matches!(vm.message.as_deref(), Some(m) if m.contains("at most 60")),
            "got {:?}",
            vm.message
        );
    }
}
