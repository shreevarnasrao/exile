//! The one-way store of the window, in two halves, so no pipe call runs on the window's
//! thread (spec addendum of 21 Nov 2026):
//!
//! - `build` runs where the view-model lives (the worker thread): it reads the view-model
//!   and turns it into a `Snapshot` of plain words, numbers and icon pixels.
//! - `apply` runs on the window's thread: it writes a snapshot into the `AppState` global,
//!   and only what changed, so the poll never resets a field the user types in or a row the
//!   keyboard is on.
//!
//! A time goes through `vm::friendly` and `ist` (R13) only when it exists.

use std::{collections::HashMap, sync::Arc};

use lockdown_core::model::{BlockAction, EndRule, ListKind, Millis};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::backend::{next_start, sched_row, time_left};
use crate::focus;
use crate::icons::Icon;
use crate::vm::{friendly, friendly_date, AppVM, CONFIRM_TEXT};
use crate::{
    AllowRow, AppRow, AppState, BlockRow, BlockedRow, ChipRow, DateValue, DayRow, HealthRow,
    HeroRow, ListRow, LockdownUI, NextRow, PickRow, SchedRow, StatsRow, StatusRow, TimeValue,
    TimedRow,
};

fn now_millis() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as Millis)
        .unwrap_or(0)
}

/// One app row with its icon pixels, when Lockdown could read them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppSnap {
    pub name: String,
    pub path: String,
    pub icon: Option<Arc<Icon>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PickSnap {
    pub app: AppSnap,
    pub ticked: bool,
    pub on_list: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeroSnap {
    pub shown: bool,
    pub id: String,
    pub can_extend: bool,
    pub list: String,
    pub kind: String,
    pub is_test: bool,
    pub until: String,
    pub intention: String,
    pub in_break: bool,
    pub phase: String,
    /// The time left of the block when the snapshot was taken; the window counts it down.
    pub left_ms: Option<Millis>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusSnap {
    pub locked: bool,
    pub testing: bool,
    pub trusted: String,
    pub time_ok: bool,
    pub time_label: String,
    pub tampered: bool,
    pub tampered_text: String,
    pub locked_text: String,
    pub side_title: String,
    pub side_detail: String,
}

/// Everything the window shows, as plain data that may cross threads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The last action of the window that this snapshot already holds.
    pub seq: u64,
    pub tab: i32,
    pub connecting: bool,
    pub service_text: String,
    pub message: String,
    pub has_dialogs: bool,
    pub service_locked: bool,
    /// The Chrome "Allow" is refused: a real block counts (service_locked) and a test
    /// counts too (finding 3 of the Status hunt, 22 Nov 2026).
    pub chrome_locked: bool,
    pub status: StatusSnap,
    // Settings
    pub use_24h: bool,
    pub block_task_manager: bool,
    pub block_settings: bool,
    pub protection_on: bool,
    pub action_index: i32,
    pub notify: [bool; 5],
    pub chrome_paths: Vec<String>,
    // Lists
    pub lists: Vec<(String, String)>,
    pub list_names: Vec<String>,
    pub list_index: i32,
    pub chosen_name: String,
    pub chosen_kind: String,
    /// True when a running or scheduled block uses the chosen list (the Delete rule).
    pub chosen_list_in_use: bool,
    pub apps: Vec<AppSnap>,
    pub recent_apps: Vec<String>,
    pub recent_index: i32,
    // New block
    pub start_index: i32,
    pub start_end_kind: i32,
    pub start_lasts_h: String,
    pub start_lasts_m: String,
    pub preset_minutes: i32,
    pub end_chips: Vec<(String, bool)>,
    pub start_end_date_words: String,
    pub start_end_time_words: String,
    pub start_end_date: (i32, i32, i32),
    pub start_end_time: (i32, i32),
    pub break_mode: i32,
    pub work_min: String,
    pub break_min: String,
    pub allowance_min: String,
    pub intention: String,
    pub start_until: String,
    pub breaks_words: String,
    pub start_warning: String,
    pub start_end_big: String,
    pub start_end_caption: String,
    pub start_list_line: String,
    pub also_blocked: String,
    pub will_close: String,
    pub focus_again_words: String,
    pub can_focus_again: bool,
    // Schedules
    pub sched_rows: Vec<[String; 5]>,
    pub schedule_list_index: i32,
    pub sched_date_words: String,
    pub sched_time_words: String,
    pub sched_date: (i32, i32, i32),
    pub sched_time: (i32, i32),
    pub sched_end_kind: i32,
    pub sched_break_mode: i32,
    pub sched_work_min: String,
    pub sched_break_min: String,
    pub sched_allowance_min: String,
    pub sched_breaks_words: String,
    pub sched_lasts_h: String,
    pub sched_lasts_m: String,
    pub sched_end_date_words: String,
    pub sched_end_time_words: String,
    pub sched_end_date: (i32, i32, i32),
    pub sched_end_time: (i32, i32),
    pub repeat_kind: i32,
    pub repeat_until_words: String,
    pub repeat_until: (i32, i32, i32),
    pub days: Vec<(String, bool)>,
    pub schedule_summary: String,
    // Status
    pub hero: HeroSnap,
    pub stats: [String; 3],
    /// id, can end later, name, ends, left, in break, is test.
    pub block_rows: Vec<(String, bool, String, String, String, bool, bool)>,
    /// id, words, can start now or end later.
    pub scheduled_next: Vec<(String, String, bool)>,
    /// True when at least one row under "Scheduled" carries its Start now and +15 min
    /// buttons, so the caption under them promises only what those rows can do (finding 6
    /// of the Status hunt, 22 Nov 2026).
    pub sched_can_change: bool,
    pub notice_rows: Vec<(String, String)>,
    pub enforcing_apps: Vec<String>,
    pub allow_rows: Vec<(String, String, bool, bool)>,
    pub blocked_rows: Vec<(String, String, String, String)>,
    pub health_rows: Vec<(bool, String)>,
    pub check_text: String,
    pub check_ok: bool,
    pub check_count: u32,
    // The confirm (R19)
    pub confirm_shown: bool,
    pub confirm_text: String,
    pub confirm_title: String,
    pub confirm_words: String,
    pub confirm_intention: String,
    pub confirm_also: String,
    pub confirm_close: String,
    // The Add apps picker
    pub picker_open: bool,
    pub picker_loading: bool,
    pub picker_query: String,
    pub picker_ticked: i32,
    pub picker_rows: Vec<PickSnap>,
}

/// The icons the worker read, by program file, so each file is read once. A miss is kept
/// only once the scan of the installed apps has ended (it may still bring the icon).
#[derive(Default)]
pub struct IconCache {
    found: HashMap<String, Option<Arc<Icon>>>,
}

impl IconCache {
    pub fn of(&mut self, vm: &AppVM, path: &str, given: Option<&Arc<Icon>>) -> Option<Arc<Icon>> {
        let key = if cfg!(windows) {
            path.to_lowercase()
        } else {
            path.to_string()
        };
        if let Some(hit) = self.found.get(&key) {
            return hit.clone();
        }
        let found = given
            .cloned()
            .or_else(|| {
                vm.installed.as_ref().and_then(|apps| {
                    apps.iter()
                        .find(|a| {
                            if cfg!(windows) {
                                a.path.eq_ignore_ascii_case(path)
                            } else {
                                a.path == path
                            }
                        })
                        .and_then(|a| a.icon.clone())
                })
            })
            .or_else(|| crate::icons::of_file(path).map(Arc::new));
        if found.is_some() || vm.installed.is_some() {
            self.found.insert(key, found.clone());
        }
        found
    }
}

fn ymd(s: &str) -> (i32, i32, i32) {
    focus::parse_ymd_hm(s, "00:00")
        .map(|(y, m, d, _, _)| (y, m as i32, d as i32))
        .unwrap_or((2026, 1, 1))
}

fn hm(s: &str) -> (i32, i32) {
    focus::parse_ymd_hm("2026-01-01", s)
        .map(|(_, _, _, h, m)| (h as i32, m as i32))
        .unwrap_or((9, 0))
}

/// The view-model as a snapshot. Pure reads, except the icon files the cache opens.
pub fn build(vm: &AppVM, icons: &mut IconCache, seq: u64) -> Snapshot {
    let s = &vm.state;
    let use_24h = s.settings.use_24h;
    let now = vm
        .status
        .as_ref()
        .and_then(|st| st.trusted_now)
        .unwrap_or_else(now_millis);
    let mut out = Snapshot {
        seq,
        tab: vm.tab as i32,
        connecting: vm.connecting(),
        service_text: vm
            .service_message()
            .map(|m| format!("{m} Lockdown tries again every 2 seconds."))
            .unwrap_or_default(),
        message: vm.message.clone().unwrap_or_default(),
        // Linux dialogs go through the desktop portal, which only a desktop session has.
        has_dialogs: cfg!(windows)
            || (cfg!(target_os = "linux")
                && std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|d| !d.is_empty())),
        service_locked: vm.locked(),
        chrome_locked: vm.chrome_locked(),
        use_24h,
        block_task_manager: s.settings.block_task_manager,
        block_settings: s.settings.block_settings,
        protection_on: s.settings.protection_on,
        action_index: match s.settings.action {
            BlockAction::Minimize => 0,
            BlockAction::Close => 1,
        },
        notify: [
            s.settings.notify_block_start,
            s.settings.notify_break_start,
            s.settings.notify_break_end,
            s.settings.notify_block_end,
            s.settings.notify_app_blocked,
        ],
        chrome_paths: s
            .settings
            .chrome_allowed
            .iter()
            .map(|c| c.path.clone())
            .collect(),
        ..Snapshot::default()
    };

    // ---- Lists ----
    out.lists = s
        .lists
        .iter()
        .map(|l| {
            let n = l.apps.len();
            let kind = if l.kind == ListKind::Allow {
                "Allow list"
            } else {
                "Block list"
            };
            (
                l.name.clone(),
                format!("{kind} · {n} app{}", if n == 1 { "" } else { "s" }),
            )
        })
        .collect();
    out.list_names = s.lists.iter().map(|l| l.name.clone()).collect();
    out.list_index = vm.list_index as i32;
    out.chosen_name = vm
        .selected_list()
        .map(|l| l.name.clone())
        .unwrap_or_default();
    out.chosen_kind = match vm.selected_list().map(|l| l.kind) {
        Some(ListKind::Allow) => "Allow list: during a block only these apps can run.",
        Some(ListKind::Block) => "Block list: during a block these apps cannot run.",
        None => "",
    }
    .to_string();
    out.chosen_list_in_use = vm.chosen_list_in_use();
    out.apps = vm
        .selected_list()
        .map(|l| l.apps.clone())
        .unwrap_or_default()
        .iter()
        .map(|e| AppSnap {
            name: crate::vm::entry_label(e),
            path: e.path.clone(),
            icon: icons.of(vm, &e.path, None),
        })
        .collect();
    out.recent_apps = vm.recent_labels();
    out.recent_index = vm.recent_index as i32;

    // ---- New block ----
    out.start_index = vm.start_index as i32;
    out.start_end_kind = vm.start_end_kind as i32;
    out.start_lasts_h = vm.start_lasts_h.clone();
    out.start_lasts_m = vm.start_lasts_m.clone();
    out.preset_minutes = vm.preset_minutes();
    let picked = vm.end_chip_picked();
    out.end_chips = vm
        .end_chips()
        .into_iter()
        .enumerate()
        .map(|(i, (label, _, _))| (label, picked == Some(i)))
        .collect();
    out.start_end_date_words = focus::date_button_words(&vm.start_end_date, now);
    out.start_end_time_words = focus::time_button_words(&vm.start_end_time, use_24h);
    out.start_end_date = ymd(&vm.start_end_date);
    out.start_end_time = hm(&vm.start_end_time);
    out.break_mode = vm.break_mode as i32;
    out.work_min = vm.work_min.clone();
    out.break_min = vm.break_min.clone();
    out.allowance_min = vm.allowance_min.clone();
    out.intention = vm.intention.clone();
    out.start_until = vm.start_until_text();
    out.breaks_words = match vm.break_mode {
        1 => "A short break after every work span. The end does not move.",
        2 => "Free minutes you spend from Now, in pieces. At most 1 free to 3 locked.",
        _ => "The block holds from start to end.",
    }
    .to_string();
    out.start_warning = vm.start_warning();
    out.start_end_big = vm.start_end_big();
    out.start_end_caption = vm.start_end_caption();
    out.start_list_line = vm.start_list_line();
    out.also_blocked = vm.also_blocked_line();
    out.will_close = vm.will_close_line();
    out.focus_again_words = vm.focus_again_words();
    out.can_focus_again = vm.can_focus_again();

    // ---- Schedules ----
    out.sched_rows = s
        .schedules
        .iter()
        .map(|sc| {
            let (list, starts, ends, repeats, state) =
                sched_row(sc, &s.lists, &friendly, &friendly_date, use_24h, now);
            [list, starts, ends, repeats, state]
        })
        .collect();
    out.schedule_list_index = vm.schedule_list_index as i32;
    out.sched_date_words = focus::date_button_words(&vm.sched_date, now);
    out.sched_time_words = focus::time_button_words(&vm.sched_time, use_24h);
    out.sched_date = ymd(&vm.sched_date);
    out.sched_time = hm(&vm.sched_time);
    out.sched_end_kind = vm.sched_end_kind as i32;
    out.sched_break_mode = vm.sched_break_mode as i32;
    out.sched_work_min = vm.sched_work_min.clone();
    out.sched_break_min = vm.sched_break_min.clone();
    out.sched_allowance_min = vm.sched_allowance_min.clone();
    out.sched_breaks_words = vm.sched_breaks_words();
    out.sched_lasts_h = vm.sched_lasts_h.clone();
    out.sched_lasts_m = vm.sched_lasts_m.clone();
    out.sched_end_date_words = focus::date_button_words(&vm.sched_end_date, now);
    out.sched_end_time_words = focus::time_button_words(&vm.sched_end_time, use_24h);
    out.sched_end_date = ymd(&vm.sched_end_date);
    out.sched_end_time = hm(&vm.sched_end_time);
    out.repeat_kind = vm.repeat_kind as i32;
    out.repeat_until_words = focus::date_button_words(&vm.repeat_until, now);
    out.repeat_until = ymd(&vm.repeat_until);
    out.days = vm.day_rows();
    out.schedule_summary = vm.schedule_summary_text();

    // ---- Status ----
    let (locked, time_ok, trusted, tampered) = match &vm.status {
        Some(st) => (
            st.locked,
            st.time_ok,
            st.trusted_now
                .map_or_else(String::new, |t| friendly(t, now, use_24h)),
            st.tampered,
        ),
        None => (false, false, String::new(), false),
    };
    let hero = vm.status.as_ref().and_then(focus::hero);
    let testing = !locked && hero.as_ref().is_some_and(|h| h.is_test);
    let until_cap = |h: &focus::Hero| match h.end {
        Some(e) => {
            let w = focus::until_words(e, now, use_24h);
            let mut c = w.chars();
            c.next()
                .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                .unwrap_or_default()
        }
        None => "Until restart".to_string(),
    };
    let (side_title, side_detail) = if vm.connecting() {
        ("Connecting…".to_string(), String::new())
    } else if vm.service_down {
        (
            "Not connected".to_string(),
            "The service is not running".to_string(),
        )
    } else if let Some(h) = hero.as_ref() {
        (
            if h.is_test { "Test running" } else { "Locked" }.to_string(),
            until_cap(h),
        )
    } else {
        ("Not locked".to_string(), vm.time_words().to_string())
    };
    out.status = StatusSnap {
        locked,
        testing,
        trusted,
        time_ok,
        time_label: vm.time_words().to_string(),
        tampered,
        tampered_text: vm.tampered_banner().unwrap_or_default().to_string(),
        locked_text: vm
            .locked_banner()
            .map(|_| "Until every block ends, nothing can be loosened. Lockdown can never be stopped or uninstalled.")
            .unwrap_or_default()
            .to_string(),
        side_title,
        side_detail,
    };
    out.hero = match &hero {
        Some(h) => HeroSnap {
            shown: true,
            id: h.id.clone(),
            can_extend: vm.status.as_ref().is_some_and(|st| {
                st.state
                    .schedules
                    .iter()
                    .any(|sc| sc.id == h.id && lockdown_core::lock::can_tighten(sc))
            }),
            list: h.list.clone(),
            kind: if h.allow { "Allow list" } else { "Block list" }.to_string(),
            is_test: h.is_test,
            until: match h.end {
                Some(e) => focus::until_words(e, now, use_24h),
                None => "until the computer restarts".to_string(),
            },
            intention: h.intention.clone(),
            in_break: h.in_break,
            phase: h.phase.clone(),
            left_ms: h.end.map(|e| e - now),
        },
        None => HeroSnap::default(),
    };
    let stats = vm.stats();
    out.stats = [
        focus::focus_words(stats.today_ms),
        focus::focus_words(stats.week_ms),
        stats.done_week.to_string(),
    ];
    // The other active blocks, under the one Status shows big. A schedule shows once.
    if let Some(st) = &vm.status {
        let lead = hero.as_ref().map(|h| h.id.clone()).unwrap_or_default();
        let mut ids: Vec<&str> = Vec::new();
        for id in st.enforcing_ids.iter().chain(st.in_break_ids.iter()) {
            if !ids.contains(&id.as_str()) && *id != lead {
                ids.push(id.as_str());
            }
        }
        for id in ids {
            let Some(sc) = st.state.schedules.iter().find(|sc| sc.id == id) else {
                continue;
            };
            let (ends, left) = match &sc.end {
                EndRule::At { end } => (friendly(*end, now, use_24h), time_left(*end, now)),
                EndRule::UntilRestart { .. } => ("restart".to_string(), String::new()),
            };
            out.block_rows.push((
                id.to_string(),
                lockdown_core::lock::can_tighten(sc),
                crate::notices::label(&st.state, id),
                ends,
                left,
                st.in_break_ids.iter().any(|b| b == id),
                sc.test_mode,
            ));
        }
        for sc in &st.state.schedules {
            if st.enforcing_ids.contains(&sc.id) || st.in_break_ids.contains(&sc.id) {
                continue;
            }
            if lockdown_core::schedule::has_ended(sc, now, "") {
                continue;
            }
            if let Some(ns) = next_start(sc, now) {
                out.scheduled_next.push((
                    sc.id.clone(),
                    format!(
                        "{}, starts {}",
                        crate::notices::label(&st.state, &sc.id),
                        friendly(ns, now, use_24h)
                    ),
                    lockdown_core::lock::can_tighten(sc),
                ));
            }
        }
    }
    // The caption under the Scheduled rows promises changes only when a listed row can
    // truly change (finding 6 of the Status hunt, 22 Nov 2026).
    out.sched_can_change = out.scheduled_next.iter().any(|(_, _, can)| *can);
    out.notice_rows = vm.notice_rows();
    out.enforcing_apps = vm.enforcing_apps.iter().map(|(l, _)| l.clone()).collect();
    out.allow_rows = vm.allowance_rows();
    out.blocked_rows = vm.blocked_rows();
    out.health_rows = vm.health_rows();
    if let Some(c) = &vm.check {
        out.check_text = c.text.clone();
        out.check_ok = c.ok;
    }
    out.check_count = vm.check_count;

    // ---- the confirm (R19) ----
    out.confirm_shown = vm.confirm_needed();
    if out.confirm_shown {
        let (title, words, intention) = vm.confirm_lines();
        out.confirm_text = vm.confirm_text().unwrap_or(CONFIRM_TEXT).to_string();
        out.confirm_title = title;
        out.confirm_words = words;
        out.confirm_intention = intention;
        out.confirm_also = vm.confirm_also_line();
        out.confirm_close = vm.confirm_will_close_line();
    }

    // ---- the Add apps picker ----
    out.picker_open = vm.picker_open;
    out.picker_loading = vm.installed.is_none();
    out.picker_query = vm.picker_query.clone();
    out.picker_ticked = vm.picker_ticked.len() as i32;
    if vm.picker_open {
        out.picker_rows = vm
            .picker_rows()
            .into_iter()
            .map(|r| PickSnap {
                app: AppSnap {
                    icon: icons.of(vm, &r.path, r.icon.as_ref()),
                    name: r.name,
                    path: r.path,
                },
                ticked: r.ticked,
                on_list: r.on_list,
            })
            .collect();
    }
    out
}

// ---- the window's half ----

thread_local! {
    // The window images of the icons, by the pixels' address, so each is copied once.
    static IMAGES: std::cell::RefCell<HashMap<usize, slint::Image>> =
        std::cell::RefCell::new(HashMap::new());
}

/// The window image of an icon, or an empty one (the row then shows a plain glyph).
pub fn image(icon: &Option<Arc<Icon>>) -> slint::Image {
    let Some(i) = icon else {
        return slint::Image::default();
    };
    let key = Arc::as_ptr(i) as usize;
    if let Some(img) = IMAGES.with(|c| c.borrow().get(&key).cloned()) {
        return img;
    }
    let img = slint::Image::from_rgba8(
        slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&i.rgba, i.w, i.h),
    );
    IMAGES.with(|c| c.borrow_mut().insert(key, img.clone()));
    img
}

fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::from(std::rc::Rc::new(VecModel::from(rows)))
}

fn strings(v: &[String]) -> ModelRc<SharedString> {
    model(v.iter().map(SharedString::from).collect())
}

fn date(v: (i32, i32, i32)) -> DateValue {
    DateValue {
        year: v.0,
        month: v.1,
        day: v.2,
    }
}

fn time(v: (i32, i32)) -> TimeValue {
    TimeValue {
        hour: v.0,
        minute: v.1,
    }
}

/// The hero row with its countdown at `left_ms`.
pub fn hero_row(h: &HeroSnap, left_ms: Option<Millis>) -> HeroRow {
    HeroRow {
        shown: h.shown,
        id: h.id.clone().into(),
        can_extend: h.can_extend,
        list: h.list.clone().into(),
        kind: h.kind.clone().into(),
        is_test: h.is_test,
        countdown: left_ms
            .map_or_else(|| "Until restart".to_string(), focus::countdown)
            .into(),
        until: h.until.clone().into(),
        intention: h.intention.clone().into(),
        in_break: h.in_break,
        phase: h.phase.clone().into(),
    }
}

/// Write a snapshot into the window: the plain values when they differ from what the window
/// holds, the rows only when they differ from the last snapshot.
pub fn apply(ui: &LockdownUI, new: &Snapshot, old: Option<&Snapshot>) {
    let g = ui.global::<AppState>();
    let changed = |f: &dyn Fn(&Snapshot) -> bool| old.is_none_or(|o| !f(o));
    macro_rules! text {
        ($get:ident, $set:ident, $v:expr) => {
            if g.$get().as_str() != $v.as_str() {
                g.$set($v.as_str().into());
            }
        };
    }
    macro_rules! val {
        ($get:ident, $set:ident, $v:expr) => {
            if g.$get() != $v {
                g.$set($v);
            }
        };
    }
    val!(get_tab_index, set_tab_index, new.tab);
    val!(get_connecting, set_connecting, new.connecting);
    text!(get_service_text, set_service_text, new.service_text);
    text!(get_message, set_message, new.message);
    val!(get_has_dialogs, set_has_dialogs, new.has_dialogs);
    val!(get_service_locked, set_service_locked, new.service_locked);
    val!(get_chrome_locked, set_chrome_locked, new.chrome_locked);
    if changed(&|o| o.status == new.status) {
        let s = &new.status;
        g.set_status_row(StatusRow {
            locked: s.locked,
            testing: s.testing,
            trusted: s.trusted.clone().into(),
            time_ok: s.time_ok,
            time_label: s.time_label.clone().into(),
            tampered: s.tampered,
            tampered_text: s.tampered_text.clone().into(),
            locked_text: s.locked_text.clone().into(),
            side_title: s.side_title.clone().into(),
            side_detail: s.side_detail.clone().into(),
        });
    }

    // Settings
    val!(get_use_24h, set_use_24h, new.use_24h);
    val!(
        get_block_task_manager,
        set_block_task_manager,
        new.block_task_manager
    );
    val!(get_block_settings, set_block_settings, new.block_settings);
    val!(get_protection_on, set_protection_on, new.protection_on);
    val!(get_action_index, set_action_index, new.action_index);
    val!(
        get_notify_block_start,
        set_notify_block_start,
        new.notify[0]
    );
    val!(
        get_notify_break_start,
        set_notify_break_start,
        new.notify[1]
    );
    val!(get_notify_break_end, set_notify_break_end, new.notify[2]);
    val!(get_notify_block_end, set_notify_block_end, new.notify[3]);
    val!(
        get_notify_app_blocked,
        set_notify_app_blocked,
        new.notify[4]
    );
    if changed(&|o| o.chrome_paths == new.chrome_paths) {
        g.set_chrome_paths(strings(&new.chrome_paths));
    }

    // Lists
    if changed(&|o| o.lists == new.lists) {
        g.set_lists(model(
            new.lists
                .iter()
                .map(|(name, kind)| ListRow {
                    name: name.into(),
                    kind: kind.into(),
                })
                .collect(),
        ));
    }
    if changed(&|o| o.list_names == new.list_names) {
        g.set_list_names(strings(&new.list_names));
    }
    val!(get_list_index, set_list_index, new.list_index);
    val!(
        get_chosen_list_in_use,
        set_chosen_list_in_use,
        new.chosen_list_in_use
    );
    // The rename field holds the list's name; it fills again only when the chosen list
    // changes, so the poll never wipes what the user types.
    if g.get_chosen_name().as_str() != new.chosen_name {
        g.set_rename_text(new.chosen_name.as_str().into());
        g.set_chosen_name(new.chosen_name.as_str().into());
    }
    text!(get_chosen_kind, set_chosen_kind, new.chosen_kind);
    if changed(&|o| o.apps == new.apps) {
        g.set_app_model(model(
            new.apps
                .iter()
                .map(|a| AppRow {
                    name: a.name.as_str().into(),
                    path: a.path.as_str().into(),
                    icon: image(&a.icon),
                })
                .collect(),
        ));
    }
    if changed(&|o| o.recent_apps == new.recent_apps) {
        g.set_recent_apps(strings(&new.recent_apps));
    }
    val!(get_recent_index, set_recent_index, new.recent_index);

    // New block
    val!(get_start_index, set_start_index, new.start_index);
    val!(get_start_end_kind, set_start_end_kind, new.start_end_kind);
    text!(get_start_lasts_h, set_start_lasts_h, new.start_lasts_h);
    text!(get_start_lasts_m, set_start_lasts_m, new.start_lasts_m);
    val!(get_preset_minutes, set_preset_minutes, new.preset_minutes);
    if changed(&|o| o.end_chips == new.end_chips) {
        g.set_end_chips(model(
            new.end_chips
                .iter()
                .map(|(l, p)| ChipRow {
                    label: l.into(),
                    picked: *p,
                })
                .collect(),
        ));
    }
    text!(
        get_start_end_date_words,
        set_start_end_date_words,
        new.start_end_date_words
    );
    text!(
        get_start_end_time_words,
        set_start_end_time_words,
        new.start_end_time_words
    );
    g.set_start_end_date(date(new.start_end_date));
    g.set_start_end_time(time(new.start_end_time));
    val!(get_break_mode, set_break_mode, new.break_mode);
    text!(get_work_min, set_work_min, new.work_min);
    text!(get_break_min, set_break_min, new.break_min);
    text!(get_allowance_min, set_allowance_min, new.allowance_min);
    text!(get_intention, set_intention, new.intention);
    text!(get_start_until, set_start_until, new.start_until);
    text!(get_breaks_words, set_breaks_words, new.breaks_words);
    text!(get_start_warning, set_start_warning, new.start_warning);
    text!(get_start_end_big, set_start_end_big, new.start_end_big);
    text!(
        get_start_end_caption,
        set_start_end_caption,
        new.start_end_caption
    );
    text!(
        get_start_list_line,
        set_start_list_line,
        new.start_list_line
    );
    text!(get_also_blocked, set_also_blocked, new.also_blocked);
    text!(get_will_close, set_will_close, new.will_close);
    text!(
        get_focus_again_words,
        set_focus_again_words,
        new.focus_again_words
    );
    val!(
        get_can_focus_again,
        set_can_focus_again,
        new.can_focus_again
    );

    // Schedules
    if changed(&|o| o.sched_rows == new.sched_rows) {
        g.set_sched_model(model(
            new.sched_rows
                .iter()
                .map(|r| SchedRow {
                    list: r[0].as_str().into(),
                    starts: r[1].as_str().into(),
                    ends: r[2].as_str().into(),
                    repeats: r[3].as_str().into(),
                    state: r[4].as_str().into(),
                })
                .collect(),
        ));
    }
    val!(
        get_schedule_list_index,
        set_schedule_list_index,
        new.schedule_list_index
    );
    text!(
        get_sched_date_words,
        set_sched_date_words,
        new.sched_date_words
    );
    text!(
        get_sched_time_words,
        set_sched_time_words,
        new.sched_time_words
    );
    g.set_sched_date(date(new.sched_date));
    g.set_sched_time(time(new.sched_time));
    val!(get_sched_end_kind, set_sched_end_kind, new.sched_end_kind);
    val!(
        get_sched_break_mode,
        set_sched_break_mode,
        new.sched_break_mode
    );
    text!(get_sched_work_min, set_sched_work_min, new.sched_work_min);
    text!(
        get_sched_break_min,
        set_sched_break_min,
        new.sched_break_min
    );
    text!(
        get_sched_allowance_min,
        set_sched_allowance_min,
        new.sched_allowance_min
    );
    text!(
        get_sched_breaks_words,
        set_sched_breaks_words,
        new.sched_breaks_words
    );
    text!(get_sched_lasts_h, set_sched_lasts_h, new.sched_lasts_h);
    text!(get_sched_lasts_m, set_sched_lasts_m, new.sched_lasts_m);
    text!(
        get_sched_end_date_words,
        set_sched_end_date_words,
        new.sched_end_date_words
    );
    text!(
        get_sched_end_time_words,
        set_sched_end_time_words,
        new.sched_end_time_words
    );
    g.set_sched_end_date(date(new.sched_end_date));
    g.set_sched_end_time(time(new.sched_end_time));
    val!(get_repeat_kind, set_repeat_kind, new.repeat_kind);
    text!(
        get_repeat_until_words,
        set_repeat_until_words,
        new.repeat_until_words
    );
    g.set_repeat_until(date(new.repeat_until));
    if changed(&|o| o.days == new.days) {
        g.set_day_model(model(
            new.days
                .iter()
                .map(|(l, c)| DayRow {
                    label: l.into(),
                    checked: *c,
                })
                .collect(),
        ));
    }
    text!(
        get_schedule_summary,
        set_schedule_summary,
        new.schedule_summary
    );

    // Status
    if changed(&|o| o.hero == new.hero) {
        g.set_hero(hero_row(&new.hero, new.hero.left_ms));
    }
    if changed(&|o| o.stats == new.stats) {
        g.set_stats(StatsRow {
            today: new.stats[0].as_str().into(),
            week: new.stats[1].as_str().into(),
            done: new.stats[2].as_str().into(),
        });
    }
    if changed(&|o| o.block_rows == new.block_rows) {
        g.set_block_rows(model(
            new.block_rows
                .iter()
                .map(
                    |(id, can_extend, name, ends, left, in_break, is_test)| BlockRow {
                        id: id.into(),
                        can_extend: *can_extend,
                        name: name.into(),
                        ends: ends.into(),
                        left: left.into(),
                        in_break: *in_break,
                        is_test: *is_test,
                    },
                )
                .collect(),
        ));
    }
    if changed(&|o| o.scheduled_next == new.scheduled_next) {
        g.set_scheduled_next(model(
            new.scheduled_next
                .iter()
                .map(|(id, text, can_tighten)| NextRow {
                    id: id.into(),
                    text: text.into(),
                    can_tighten: *can_tighten,
                })
                .collect(),
        ));
    }
    val!(
        get_scheduled_can_change,
        set_scheduled_can_change,
        new.sched_can_change
    );
    if changed(&|o| o.notice_rows == new.notice_rows) {
        g.set_notice_rows(model(
            new.notice_rows
                .iter()
                .map(|(t, at)| TimedRow {
                    text: t.into(),
                    at: at.into(),
                })
                .collect(),
        ));
    }
    if changed(&|o| o.enforcing_apps == new.enforcing_apps) {
        g.set_enforcing_apps(strings(&new.enforcing_apps));
    }
    if changed(&|o| o.allow_rows == new.allow_rows) {
        g.set_allow_rows(model(
            new.allow_rows
                .iter()
                .map(|(name, left, running, can_start)| AllowRow {
                    name: name.into(),
                    left: left.into(),
                    running: *running,
                    can_start: *can_start,
                })
                .collect(),
        ));
    }
    if changed(&|o| o.health_rows == new.health_rows) {
        g.set_health_rows(model(
            new.health_rows
                .iter()
                .map(|(ok, text)| HealthRow {
                    ok: *ok,
                    text: text.into(),
                })
                .collect(),
        ));
    }
    text!(get_check_text, set_check_text, new.check_text);
    val!(get_check_ok, set_check_ok, new.check_ok);
    if changed(&|o| o.check_count == new.check_count) {
        g.set_check_running(false);
    }
    if changed(&|o| o.blocked_rows == new.blocked_rows) {
        g.set_blocked_rows(model(
            new.blocked_rows
                .iter()
                .map(|(name, reason, path, at)| BlockedRow {
                    name: name.into(),
                    reason: reason.into(),
                    path: path.into(),
                    at: at.into(),
                })
                .collect(),
        ));
    }

    // The confirm (R19)
    val!(get_confirm_shown, set_confirm_shown, new.confirm_shown);
    text!(get_confirm_text, set_confirm_text, new.confirm_text);
    text!(get_confirm_title, set_confirm_title, new.confirm_title);
    text!(get_confirm_words, set_confirm_words, new.confirm_words);
    text!(
        get_confirm_intention,
        set_confirm_intention,
        new.confirm_intention
    );
    text!(get_confirm_also, set_confirm_also, new.confirm_also);
    text!(get_confirm_close, set_confirm_close, new.confirm_close);

    // The Add apps picker
    val!(get_picker_open, set_picker_open, new.picker_open);
    val!(get_picker_loading, set_picker_loading, new.picker_loading);
    text!(get_picker_query, set_picker_query, new.picker_query);
    val!(get_picker_ticked, set_picker_ticked, new.picker_ticked);
    if changed(&|o| o.picker_rows == new.picker_rows) {
        let rows = g.get_picker_rows();
        let fresh: Vec<PickRow> = new
            .picker_rows
            .iter()
            .map(|r| PickRow {
                name: r.app.name.as_str().into(),
                path: r.app.path.as_str().into(),
                icon: image(&r.app.icon),
                ticked: r.ticked,
                on_list: r.on_list,
            })
            .collect();
        // A tick changes one row: change it in place, so the keyboard stays on that row.
        let same_rows = old.is_some_and(|o| {
            o.picker_rows.len() == new.picker_rows.len()
                && o.picker_rows
                    .iter()
                    .zip(&new.picker_rows)
                    .all(|(a, b)| a.app == b.app)
        });
        if same_rows && rows.row_count() == fresh.len() {
            for (i, r) in fresh.into_iter().enumerate() {
                if rows.row_data(i).is_some_and(|d| d.ticked != r.ticked) {
                    rows.set_row_data(i, r);
                }
            }
        } else {
            g.set_picker_rows(model(fresh));
        }
    }
}

#[cfg(test)]
mod tests {
    //! The Status scenes of `build`, for the words that promise what a button does.

    use super::*;
    use crate::backend::FakeBackend;
    use lockdown_core::{
        ist,
        model::{AppList, Repeat, Schedule, State},
    };

    const DAY_MS: Millis = 86_400_000;

    /// A state with one block list, for the Status scenes.
    fn state_with(now: Millis, schedules: Vec<Schedule>) -> State {
        State {
            lists: vec![AppList {
                id: "l1".into(),
                name: "Coding".into(),
                kind: ListKind::Block,
                apps: Vec::new(),
            }],
            last_trusted: Some(now),
            schedules,
            ..State::default()
        }
    }

    fn snap_of(state: State, now: Millis) -> Snapshot {
        let mut vm = AppVM::new(
            Box::new(FakeBackend {
                now: Some(now),
                time_ok: true,
                ..Default::default()
            }),
            state,
        );
        vm.refresh();
        build(&vm, &mut IconCache::default(), 1)
    }

    #[test]
    fn scheduled_caption_shows_only_when_a_row_can_change() {
        // Finding 6 of the Status hunt (22 Nov 2026): the caption under the Scheduled
        // rows promises only rows that carry their change buttons (R18 addendum), so
        // repeating and until-restart blocks alone show none.
        let now = ist::from_ist(2026, 11, 21, 15, 0);
        let rep = Schedule {
            id: "rep".into(),
            list_id: "l1".into(),
            start: now + DAY_MS,
            end: EndRule::At {
                end: now + DAY_MS + 3_600_000,
            },
            repeat: Some(Repeat::Daily {
                until: now + 7 * DAY_MS,
            }),
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        };
        let restart = Schedule {
            id: "boot".into(),
            list_id: "l1".into(),
            start: now + 2 * DAY_MS,
            end: EndRule::UntilRestart {
                boot_id: "b".into(),
            },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        };
        let once = Schedule {
            id: "once".into(),
            list_id: "l1".into(),
            start: now + 3 * DAY_MS,
            end: EndRule::At {
                end: now + 3 * DAY_MS + 3_600_000,
            },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        };
        // Both rows are listed; neither can be changed, so the caption promises nothing.
        let snap = snap_of(state_with(now, vec![rep.clone(), restart.clone()]), now);
        assert_eq!(snap.scheduled_next.len(), 2, "both rows are listed");
        assert!(
            snap.scheduled_next.iter().all(|(_, _, can)| !can),
            "a repeat and an until-restart block cannot be changed"
        );
        assert!(!snap.sched_can_change);
        // A one-time block joins the list: the caption may come, for its own row.
        let snap = snap_of(state_with(now, vec![rep, restart, once]), now);
        assert_eq!(snap.scheduled_next.len(), 3);
        assert!(snap.sched_can_change);
        assert!(
            snap.scheduled_next
                .iter()
                .any(|(id, _, can)| id == "once" && *can),
            "the one-time block is the row the caption may promise for"
        );
        assert!(
            snap.scheduled_next
                .iter()
                .filter(|(id, _, _)| id != "once")
                .all(|(_, _, can)| !can),
            "the other rows still cannot change"
        );
    }
}
