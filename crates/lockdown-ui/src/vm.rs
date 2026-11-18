//! The view-model of T16: plain Rust on model and ipc types, no Slint types, no window, and no
//! lock calls. It keeps `model::State`, mirrors the live `ipc::Status` and the recent apps, and
//! turns the user's actions into `ipc::Request` values for the backend. It decides nothing about
//! blocking: the backend does (the fake applies with no lock rules; the service judges).
//!
//! R19: a save that cannot be undone does not go out before the confirm action. Cancel drops it
//! and sends nothing. The dialog text is the exact task text.
//!
//! ist may still be todo before T10 merges, so this module calls format_ist and from_ist only
//! from a user action, never inside a test, and always behind catch_unwind. The fallback shows
//! the raw minutes and a note.

use lockdown_core::{
    ipc::{Request, Response, Status},
    ist,
    lock::Change,
    model::{
        AppEntry, AppList, Breaks, EndRule, ListKind, Millis, Repeat, Schedule, Settings, State,
    },
};

use crate::backend::Backend;

/// The exact dialog text of every save that cannot be undone (R19).
pub const CONFIRM_TEXT: &str = "This cannot be undone.";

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
    (Tab::Status, "Status"),
];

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
    fn title(self) -> &'static str {
        TABS[self as usize].1
    }

    pub fn from_index(i: i32) -> Tab {
        TABS[i.clamp(0, 6) as usize].0
    }

}

/// The tab titles in order (R42), read from the view-model.
pub fn tab_titles() -> [&'static str; 7] {
    TABS.map(|t| t.1)
}

/// The tab the window opens on (R50): Start when a list exists, else Lists.
pub fn initial_tab(state: &State) -> Tab {
    if state.lists.is_empty() { Tab::Lists } else { Tab::Start }
}

/// The end rule of the next block (R7, R8): Timer at a date and time, or Until restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndChoice {
    Timer,
    Restart,
}

pub fn end_choice_from(i: i32) -> EndChoice {
    if i >= 1 { EndChoice::Restart } else { EndChoice::Timer }
}

fn now_millis() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as Millis)
        .unwrap_or(0)
}

/// Minutes: a whole count from 1 to 120.
fn parse_minutes(s: &str) -> Option<u32> {
    let m = s.trim().parse().ok()?;
    ((1..=120).contains(&m)).then_some(m)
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

/// A display instant in IST, or a minute fallback while T10 holds `ist` (R13).
pub fn show_time(t: Millis, use_24h: bool) -> String {
    std::panic::catch_unwind(|| ist::format_ist(t, use_24h))
        .unwrap_or_else(|_| format!("{t} (the IST view needs T10)"))
}

/// The label of a repeat for the schedules tab.
pub fn repeat_text(r: Option<&Repeat>) -> String {
    match r {
        None => "once".to_string(),
        Some(Repeat::Daily { .. }) => "daily".to_string(),
        Some(Repeat::Weekdays { days, .. }) => {
            let names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
            let day = |d: &u8| names[(*d).min(6) as usize];
            format!(
                "on {}",
                days.iter().map(day).collect::<Vec<_>>().join(" ")
            )
        }
    }
}

/// One row of the app list: the app and whether it is on the current list.
pub type AppRowData = (AppEntry, bool);

/// The view-model the window reads. The backend stays private: a save request is not sent
/// outside the confirm flow (R19).
pub struct AppVM {
    backend: Box<dyn Backend>,
    pub tab: Tab,
    pub state: State,
    pub status: Option<Status>,
    pub recent: Vec<AppEntry>,
    pub list_index: usize,
    pub start_index: usize,
    pub new_list_kind: usize,
    /// The end rule of the next block: `true` = Timer at a date and time (IST), else Until restart.
    pub end_timer: bool,
    pub timer_date: String,
    pub timer_time: String,
    pub work_min: String,
    pub break_min: String,
    pub minutes: String,
    pub message: Option<String>,
    pending: Option<Request>,
}

impl AppVM {
    /// The bar picks a pane from the index (R42).
    pub fn open_tab(&mut self, i: i32) {
        self.tab = Tab::from_index(i);
    }

    pub fn new(backend: Box<dyn Backend>, state: State) -> Self {
        // The fake mirrors the state it is opened with, so a refresh after a save reads the
        // same lists back (R3); the pipe leaves the state to the service.
        if let Some(fake) =
            backend.as_any().downcast_mut::<backend::FakeBackend>()
        {
            fake.state = state.clone();
        }
        let tab = initial_tab(&state);
        let (work_min, break_min) = state
            .schedules
            .last()
            .and_then(|s| s.breaks)
            .map_or_else(
                || ("25".to_string(), "5".to_string()),
                |b| (b.work_min.to_string(), b.break_min.to_string()),
            );
        AppVM {
            backend,
            tab,
            state,
            status: None,
            recent: Vec::new(),
            list_index: 0,
            start_index: 0,
            new_list_kind: 0,
            end_timer: true,
            timer_date: String::new(),
            timer_time: String::new(),
            work_min,
            break_min,
            minutes: "60".to_string(),
            message: None,
            pending: None,
        }
    }

    pub fn selected_list(&self) -> Option<&AppList> {
        self.state.lists.get(self.list_index)
    }

    /// The current list's apps as checkbox rows, with the recent apps (R3) first.
    pub fn app_rows(&self) -> Vec<AppRowData> {
        let Some(list) = self.selected_list() else { return Vec::new() };
        let on = |e: &AppEntry| list.apps.iter().any(|a| a.path == e.path);
        let mut rows: Vec<AppRowData> = self
            .recent
            .iter()
            .cloned()
            .map(|e| {
                let on = on(&e);
                (e, on)
            })
            .collect();
        for e in &list.apps {
            if !rows.iter().any(|(r, _)| r.path == e.path) {
                rows.push((e.clone(), true));
            }
        }
        rows
    }

    // ---- the confirm dialog (R19) ----

    fn save(&mut self, change: Change) {
        if matches!(
            change,
            Change::StartNow { .. } | Change::AddSchedule { .. }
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

    /// The user pressed Yes, lock it: the waiting save goes out now.
    pub fn confirm(&mut self) {
        if let Some(req) = self.pending.take() {
            self.call(req);
        }
    }

    /// The user pressed Cancel: the save is dropped and nothing is sent (R19).
    pub fn cancel(&mut self) {
        self.pending = None;
    }

    // ---- backend calls ----

    fn call(&mut self, req: Request) -> Option<Response> {
        match self.backend.call(req) {
            Ok(res) => Some(res),
            Err(e) => {
                self.message = Some(format!("{e}"));
                None
            }
        }
    }

    fn send(&mut self, req: Request) {
        match self.call(req) {
            Some(Response::Error { message }) => self.message = Some(message),
            _ => {}
        }
        self.refresh();
    }

    /// Pull GetStatus (R34) and Recent (R3) and mirror them.
    pub fn refresh(&mut self) {
        self.status = None;
        self.message = None;
        if let Some(Response::Status { status }) = self.call(Request::GetStatus) {
            self.status = Some(status);
        }
        if let Some(status) = &self.status {
            self.state = status.state.clone();
        }
        self.recent = match self.call(Request::Recent) {
            Some(Response::Recent { apps }) => apps,
            _ => Vec::new(),
        };
        if self.list_index >= self.state.lists.len() {
            self.list_index = self.state.lists.len().saturating_sub(1);
        }
        if self.start_index >= self.state.lists.len() {
            self.start_index = self.state.lists.len().saturating_sub(1);
        }
    }

    // ---- Settings (R10 to R14): the switches ride one UpdateSettings, sent from the window ----

    /// One UpdateSettings to the backend. The service judges the loosening (R22).
    pub fn save_settings(&mut self, settings: Settings) {
        self.send(Request::Change {
            change: Change::UpdateSettings { settings },
        });
    }

    // ---- Lists (R15, R3 to R6) ----

    pub fn pick_list(&mut self, i: i32) {
        if self.state.lists.is_empty() { return; }
        self.list_index = (i.clamp(0, 128) as usize).min(self.state.lists.len() - 1);
    }

    fn change_list(&mut self, set: impl FnOnce(&mut AppList)) {
        let Some(mut list) = self.selected_list().cloned() else { return };
        set(&mut list);
        self.send(Request::Change {
            change: Change::UpdateList { list },
        });
    }

    /// One checkbox row changed: the app joins or leaves the current list. The service judges
    /// whether the edit is stricter or looser (R20, R22); this crate judges nothing.
    pub fn toggle_app(&mut self, i: usize, checked: bool) {
        let Some((entry, _)) = self.app_rows().get(i).cloned() else { return };
        self.change_list(|l| {
            l.apps.retain(|a| a.name != entry.name);
            if checked {
                l.apps.push(entry);
            }
        });
    }

    /// R3: the first app of the last session joins the current list.
    pub fn add_recent_app(&mut self) {
        let Some(entry) = self.recent.first().cloned() else {
            self.message = Some("The last session opened no apps".to_string());
            return;
        };
        self.change_list(|l| l.apps.push(entry));
    }

    /// R4 in v1: the exe path comes from a text field, for no system packages (no native dialog).
    pub fn add_exe_path(&mut self, path: &str) {
        let p = path.trim();
        if p.is_empty() {
            self.message = Some("Give the exe file".to_string());
            return;
        }
        let name = std::path::Path::new(p)
            .file_name()
            .and_then(|n| n.to_str())
            .map_or_else(|| p.to_string(), ToString::to_string);
        let entry = AppEntry {
            path: p.to_string(),
            name,
            original_filename: None,
            product_name: None,
            sha256: None,
        };
        self.change_list(|l| l.apps.push(entry));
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
        let list = match parsed.get("list").cloned().map(serde_json::from_value::<AppList>) {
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
        let Some(list) = self.selected_list().cloned() else { return };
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

    /// R15: a new list, allow or block by the picker.
    pub fn new_list(&mut self, name: &str) {
        let n = name.trim();
        if n.is_empty() {
            self.message = Some("Name the new list".to_string());
            return;
        }
        let now = now_millis();
        self.send(Request::Change {
            change: Change::CreateList {
                list: AppList {
                    id: format!("list-{now}"),
                    name: n.to_string(),
                    kind: if self.new_list_kind >= 1 { ListKind::Block } else { ListKind::Allow },
                    apps: Vec::new(),
                },
            },
        });
    }

    pub fn set_new_list_kind(&mut self, i: i32) {
        self.new_list_kind = (i >= 1) as usize;
    }

    // ---- Duration (R7, R8) ----

    pub fn set_end_timer(&mut self, timer: bool) {
        self.end_timer = timer;
    }

    pub fn set_timer_date(&mut self, s: String) {
        self.timer_date = s;
    }

    pub fn set_timer_time(&mut self, s: String) {
        self.timer_time = s;
    }

    /// The end rule from the Duration fields: Timer ends at the chosen IST date and time, or
    /// Until restart with an empty boot id. Bad text stands back to Until restart, with a note.
    fn end_rule(&mut self, choice: EndChoice) -> EndRule {
        if choice == EndChoice::Restart {
            return EndRule::UntilRestart {
                boot_id: String::new(),
            };
        }
        let (Some((y, mo, d)), Some((h, mi))) =
            (parse_date(&self.timer_date), parse_time(&self.timer_time))
        else {
            self.message = Some("Timer needs the date as YYYY-MM-DD and the time as HH:MM".to_string());
            return EndRule::UntilRestart {
                boot_id: String::new(),
            };
        };
        // ist::from_ist may still be todo; this runs on a user click only, never in a test.
        match std::panic::catch_unwind(|| ist::from_ist(y, mo, d, h, mi)) {
            Ok(end) => EndRule::At { end },
            Err(_) => {
                self.message = Some(
                    "The IST calendar needs T10; the block ends at the next restart".to_string(),
                );
                EndRule::UntilRestart {
                    boot_id: String::new(),
                }
            }
        }
    }

    // ---- Breaks (R9) ----

    pub fn set_breaks(&mut self, work: String, brk: String) {
        self.work_min = work;
        self.break_min = brk;
    }

    fn parse_breaks(&mut self) -> Option<Breaks> {
        let work = parse_minutes(&self.work_min);
        let brk = parse_minutes(&self.break_min);
        let (Some(w), Some(b)) = (work, brk) else {
            self.message = Some("Breaks needs the work and break minutes".to_string());
            return None;
        };
        if b >= w {
            self.message = Some("The break must be shorter than the work span".to_string());
            return None;
        }
        Some(Breaks { work_min: w, break_min: b })
    }

    // ---- Start (R21, R31) ----

    pub fn set_start_list(&mut self, i: i32) {
        if self.state.lists.is_empty() { return; }
        self.start_index = (i.clamp(0, 128) as usize).min(self.state.lists.len() - 1);
    }

    pub fn set_minutes(&mut self, s: String) {
        self.minutes = s;
    }

    /// R21: a block now, at most 120 minutes, with the list. It cannot be undone, so it waits
    /// for the confirm (R19). The Duration tab only sets the end rule of a new schedule, so a
    /// Start now carries no end rule; the service decides the ends (R21 reads like a schedule).
    pub fn start_now(&mut self) {
        let Some(list) = self.state.lists.get(self.start_index).cloned() else {
            self.message = Some("Pick a list first".to_string());
            return;
        };
        let Some(minutes) = parse_minutes(&self.minutes) else {
            self.message = Some("Minutes for Start now: a count from 5 to 120".to_string());
            return;
        };
        let start = now_millis();
        self.save(Change::StartNow {
            list_id: list.id,
            minutes,
            id: format!("now-{start}"),
        });
    }

    /// R31: test mode, 5 to 10 minutes. It can be cancelled, so it needs no confirm.
    pub fn start_test(&mut self, minutes: u32) {
        let Some(list) = self.state.lists.get(self.start_index).cloned() else {
            self.message = Some("Pick a list first".to_string());
            return;
        };
        let minutes = minutes.clamp(5, 10);
        let start = now_millis();
        self.send(Request::Change {
            change: Change::StartTest {
                list_id: list.id,
                minutes,
                id: format!("test-{start}"),
            },
        });
    }

    // ---- Schedules (R16, R18) ----

    pub fn set_work_min(&mut self, s: String) {
        self.work_min = s;
    }

    pub fn set_break_min(&mut self, s: String) {
        self.break_min = s;
    }

    /// A new schedule from the picked list, with the end rule of the Duration tab and the breaks
    /// of the Breaks tab. R18: once saved it is fixed, so the save waits for the confirm (R19).
    pub fn add_schedule(&mut self, end: EndChoice) {
        self.new_schedule(end);
    }

    /// A new schedule from the picked list, with the end rule of the Duration tab and the breaks
    /// of the Breaks tab. R18: once saved it is fixed, so it cannot be undone and it waits for
    /// the confirm (R19). The repeat picker comes in v2 (R46 stays with the core).
    pub fn new_schedule(&mut self, end: EndChoice) {
        let Some(list) = self.state.lists.get(self.list_index).cloned() else { return };
        let Some(breaks) = self.parse_breaks() else { return };
        let start = now_millis();
        let end_rule = self.end_rule(end);
        self.save(Change::AddSchedule {
            schedule: Schedule {
                id: format!("sch-{start}"),
                list_id: list.id,
                start,
                end: end_rule,
                repeat: None,
                breaks: Some(breaks),
                test_mode: false,
                cancelled: false,
            },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::FakeBackend;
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
            ["Settings", "Lists", "Duration", "Breaks", "Start", "Schedules", "Status"]
        );
        // The window opens on Start when a list exists (R50), else on Lists.
        assert_eq!(initial_tab(&state_one_list()), Tab::Start);
        assert_eq!(initial_tab(&State::default()), Tab::Lists);
        let vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        assert_eq!(vm.tab, Tab::Start);
        assert_eq!(vm.app_rows().len(), 0);
        assert_eq!(vm.selected_list().map(|l| l.id.as_str()), Some("l1"));
    }

    #[test]
    fn r19_confirm_before_save() {
        // Start now waits for the confirm; Cancel sends nothing (R19).
        let mut vm = AppVM::new(Box::new(FakeBackend::default()), state_one_list());
        vm.start_now();
        assert_eq!(vm.confirm_text(), Some(CONFIRM_TEXT));
        assert!(vm.confirm_needed());
        {
            let Some(fake) = vm.backend.as_any().downcast_ref::<FakeBackend>() else {
                panic!("not the fake backend");
            };
            assert!(fake.sent.is_empty());
        }
        vm.cancel();
        assert!(vm.confirm_text().is_none());
        {
            let fake = vm.backend.as_any().downcast_ref::<FakeBackend>().unwrap();
            assert!(fake.sent.is_empty());
        }
        vm.start_now();
        vm.confirm();
        {
            let fake = vm.backend.as_any().downcast_ref::<FakeBackend>().unwrap();
            assert_eq!(fake.sent.len(), 1);
        }
        vm.refresh();
        assert_eq!(vm.state.schedules.len(), 1);
        // A new schedule also cannot be undone, so it waits for the same dialog (R19). The
        // Breaks tab set its minutes first, as a user would.
        vm.set_breaks("25".to_string(), "5".to_string());
        vm.add_schedule(EndChoice::Restart);
        assert_eq!(vm.confirm_text(), Some(CONFIRM_TEXT));
    }
}
