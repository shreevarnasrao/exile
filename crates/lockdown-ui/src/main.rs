//! lockdown: the Slint window of T16 (R34, R42, R50). It decides nothing: the view-model keeps the
//! state, and the backend sends the `ipc::Request` values on the pipe. `--fake` picks the
//! in-memory backend, for tests and screenshots. Every save that cannot be undone waits for the
//! confirm dialog (R19). The tabs sit in the R42 order; Start now stays reachable in 3 clicks,
//! and every control is reachable with Tab (R50).

mod backend;
mod vm;

slint::include_modules!();

use std::{cell::RefCell, rc::Rc};

use lockdown_core::model::{AppEntry, AppList, BlockAction, EndRule, ListKind, Schedule, Settings};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::backend::{Backend, FakeBackend, PipeBackend, list_row, sched_row};
use crate::vm::{AppVM, CONFIRM_TEXT, EndChoice, Tab, end_choice_from, show_time, tab_titles};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fake = std::env::args().nth(1).as_deref() == Some("--fake");
    let backend: Box<dyn Backend> = if fake {
        Box::new(FakeBackend::default())
    } else {
        Box::new(PipeBackend::connect()?)
    };
    let state = if fake { demo_state() } else { State::default() };
    let app = Rc::new(RefCell::new(AppVM::new(backend, state)));
    let ui = LockdownUI::new()?;
    store(&app, &ui);
    wire(&app, &ui);
    ui.run()?;
    Ok(())
}

type App = Rc<RefCell<AppVM<Box<dyn Backend>>>>;

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The demo state of `--fake`: one list, one schedule, and one recent app. The schedule ends at
/// the next restart, so nothing calls `ist` here.
fn demo_state() -> State {
    let now = now_millis();
    State {
        generation: 1,
        settings: Settings::default(),
        lists: vec![AppList {
            id: "l1".into(),
            name: "Focus".into(),
            kind: ListKind::Block,
            apps: vec![AppEntry {
                path: "C:\\apps\\chrome.exe".into(),
                name: "chrome.exe".into(),
                original_filename: None,
                product_name: None,
                sha256: None,
            }],
        }],
        schedules: vec![Schedule {
            id: "demo".into(),
            list_id: "l1".into(),
            start: now,
            end: EndRule::UntilRestart {
                boot_id: String::new(),
            },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
        }],
        recent: vec![AppEntry {
            path: "C:\\apps\\code.exe".into(),
            name: "code.exe".into(),
            original_filename: None,
            product_name: None,
            sha256: None,
        }],
        ..State::default()
    }
}

fn list_name(state: &State, id: &str) -> String {
    state
        .lists
        .iter()
        .find(|l| l.id == id)
        .map_or_else(|| id.to_string(), |l| l.name.clone())
}

/// The action of a block from the Settings box: minimize, or close (R12).
fn action_from(i: i32) -> BlockAction {
    if i >= 1 { BlockAction::Close } else { BlockAction::Minimize }
}

/// The one-way store: view-model into the window, after every change. A time goes through `ist`
/// (R13) only when it exists.
fn store(app: &App, ui: &LockdownUI) {
    let vm = app.borrow();
    let s = &vm.state;
    let use_24h = s.use_24h;

    ui.set_tab_titles(ModelRc::from(Rc::new(VecModel::from(
        tab_titles().map(SharedString::from).to_vec(),
    ))));
    ui.set_tab_index(vm.tab as i32);
    ui.set_confirm_shown(vm.confirm_needed());
    ui.set_confirm_text(CONFIRM_TEXT.into());
    ui.set_message(vm.message.clone().unwrap_or_default().into());

    // Settings tab: the switches of model::Settings, and the action box (R10 to R14).
    ui.set_use_24h(s.use_24h);
    ui.set_block_task_manager(s.block_task_manager);
    ui.set_block_settings(s.block_settings);
    ui.set_protection_on(s.protection_on);
    ui.set_action_index(match s.action {
        BlockAction::Minimize => 0,
        BlockAction::Close => 1,
    });
    ui.set_action_list(ModelRc::from(Rc::new(VecModel::from(vec![
        SharedString::from("Minimize"),
        SharedString::from("Close"),
    ]))));
    ui.set_notify_block_start(s.notify_block_start);
    ui.set_notify_break_start(s.notify_break_start);
    ui.set_notify_break_end(s.notify_break_end);
    ui.set_notify_block_end(s.notify_block_end);

    // Lists tab: the lists, the apps as checkbox rows, and the recent apps (R15, R3).
    ui.set_lists(ModelRc::from(Rc::new(VecModel::from(
        s.lists
            .iter()
            .map(|l| {
                let (name, kind) = list_row(l);
                ListRow {
                    name: name.into(),
                    kind: kind.into(),
                }
            })
            .collect::<Vec<ListRow>>(),
    ))));
    ui.set_list_index(vm.list_index as i32);
    // The names of the lists, for the pickers ([string] models stay in step with the rows).
    ui.set_list_names(ModelRc::from(Rc::new(VecModel::from(
        s.lists.iter().map(|l| SharedString::from(l.name.clone())).collect::<Vec<SharedString>>(),
    ))));
    // The kind of the next New list (R15): an allow list, or a block list.
    ui.set_list_kinds(ModelRc::from(Rc::new(VecModel::from(vec![
        SharedString::from("Allow list"),
        SharedString::from("Block list"),
    ]))));
    ui.set_new_list_kind(vm.new_list_kind as i32);
    ui.set_apps(ModelRc::from(Rc::new(VecModel::from(
        vm.app_rows()
            .into_iter()
            .map(|(e, on)| AppRow {
                name: e.name.clone().into(),
                checked: on,
            })
            .collect::<Vec<AppRow>>(),
    ))));

    // Duration tab: the end rule of the next block (R7, R8), and the Breaks minutes (R9).
    ui.set_end_mode(if vm.end_timer { 0 } else { 1 });
    ui.set_timer_date(vm.timer_date.clone().into());
    ui.set_timer_time(vm.timer_time.clone().into());
    ui.set_work_min(vm.work_min.clone().into());
    ui.set_break_min(vm.break_min.clone().into());

    // Start tab: the same list picker, the minutes (R21).
    ui.set_start_lists(ModelRc::from(Rc::new(VecModel::from(
        s.lists
            .iter()
            .map(|l| ListRow {
                name: l.name.clone().into(),
                kind: match l.kind {
                    ListKind::Allow => "Allow",
                    ListKind::Block => "Block",
                }
                .into(),
            })
            .collect::<Vec<ListRow>>(),
    ))));
    ui.set_start_index(vm.start_index as i32);
    ui.set_start_names(ModelRc::from(Rc::new(VecModel::from(
        s.lists.iter().map(|l| SharedString::from(l.name.clone())).collect::<Vec<SharedString>>(),
    ))));
    ui.set_start_minutes(vm.minutes.clone().into());

    // Schedules tab: start, end, repeat (R16, R18). A time goes through `ist` (R13).
    ui.set_sched_model(ModelRc::from(Rc::new(VecModel::from(
        s.schedules
            .iter()
            .map(|sc| {
                let (list, span, repeat) = sched_row(sc, s, &show_time, use_24h);
                SchedRow {
                    list: list.into(),
                    span: span.into(),
                    repeat: repeat.into(),
                }
            })
            .collect::<Vec<SchedRow>>(),
    ))));

    // Status tab: the active and scheduled blocks, the trusted time, and the flag (R42).
    let (locked, time_ok, in_break, trusted) = match &vm.status {
        Some(st) => (
            st.locked,
            st.time_ok,
            st.in_break_ids.len().to_string(),
            st.trusted_now
                .map_or_else(|| "unknown yet".to_string(), |t| show_time(t, use_24h)),
        ),
        None => (
            false,
            false,
            "none".to_string(),
            "unknown yet".to_string(),
        ),
    };
    ui.set_status(StatusRow {
        locked,
        trusted: trusted.into(),
        time_ok,
        active: vm
            .status
            .as_ref()
            .map_or_else(
                || "none".to_string(),
                |st| {
                    st.enforcing_ids
                        .iter()
                        .map(|id| list_name(s, id))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            )
            .into(),
        scheduled: s
            .schedules
            .iter()
            .map(|sc| list_name(s, &sc.list_id))
            .collect::<Vec<_>>()
            .join(", ")
            .into(),
        in_break: in_break.into(),
    });
}

// ---- the callback binders ----

/// One callback: one borrow of the view-model runs the action, then the store runs again.
macro_rules! bind {
    ($fn_:ident, ($($arg:ident : $ty:ty),*), $app:expr, $weak:expr, $act:expr) => {
        {
            let app = $app.clone();
            let weak: slint::Weak<LockdownUI> = $weak;
            let act: fn(&mut AppVM<Box<dyn Backend>>, &LockdownUI $(, $ty)*) = $act;
            $ui.$fn_(move |$($arg : $ty),*| {
                let Some(ui) = weak.upgrade() else { return };
                let Ok(mut vm) = app.try_borrow_mut() else { return };
                act(&mut vm, &ui $(, $arg)*);
                drop(vm);
                store(&app, &ui);
            });
        }
    };
}

/// The callbacks: one click becomes one `ipc::Request` through the view-model (R34, R42).
fn wire(app: &App, ui: &LockdownUI) {
    // Tabs (R42, R50): the bar picks a pane; the window opened on Start when a list existed.
    bind!(on_tab_picked, (i: i32), app, ui.as_weak(), |vm, ui, i| vm.open_tab(i));

    // Settings: the switches ride one UpdateSettings at the Save settings click (R10 to R14);
    // the service judges the loosening (R22).
    bind!(on_save_settings, (), app, ui.as_weak(), |vm, ui| {
        let mut s = vm.state.settings.clone();
        s.use_24h = ui.get_use_24h();
        s.block_task_manager = ui.get_block_task_manager();
        s.block_settings = ui.get_block_settings();
        s.protection_on = ui.get_protection_on();
        s.action = action_from(ui.get_action_index());
        s.notify_block_start = ui.get_notify_block_start();
        s.notify_break_start = ui.get_notify_break_start();
        s.notify_break_end = ui.get_notify_break_end();
        s.notify_block_end = ui.get_notify_block_end();
        vm.save_settings(s);
    });

    // The text fields of Duration, Breaks, and Start; and the picks (R7, R8, R21).
    bind!(on_timer_date_changed, (s: SharedString), app, ui.as_weak(), |vm, ui, s| vm.set_timer_date(s.to_string()));
    bind!(on_timer_time_changed, (s: SharedString), app, ui.as_weak(), |vm, ui, s| vm.set_timer_time(s.to_string()));
    bind!(on_work_min_changed, (s: SharedString), app, ui.as_weak(), |vm, ui, s| vm.set_breaks(s.to_string(), vm.break_min.clone()));
    bind!(on_break_min_changed, (s: SharedString), app, ui.as_weak(), |vm, ui, s| vm.set_breaks(vm.work_min.clone(), s.to_string()));
    bind!(on_start_minutes_changed, (s: SharedString), app, ui.as_weak(), |vm, ui, s| vm.set_minutes(s.to_string()));
    bind!(on_end_picked, (i: i32), app, ui.as_weak(), |vm, ui, i| vm.set_end_timer(i == 0));
    bind!(on_list_picked, (i: i32), app, ui.as_weak(), |vm, ui, i| vm.pick_list(i));
    bind!(on_start_picked, (i: i32), app, ui.as_weak(), |vm, ui, i| vm.set_start_list(i));

    // Lists: the adds, the checkbox row, and New list (R3 to R6, R15). The service judges R20.
    bind!(on_app_toggled, (i: i32, on: bool), app, ui.as_weak(), |vm, ui, i, on| vm.toggle_app(i, on));
    bind!(on_add_recent_app, (), app, ui.as_weak(), |vm, ui| vm.add_recent_app());
    bind!(on_add_exe, (p: SharedString), app, ui.as_weak(), |vm, ui, p| vm.add_exe_path(&p));
    bind!(on_do_import, (p: SharedString), app, ui.as_weak(), |vm, ui, p| vm.import_from(&p));
    bind!(on_do_export, (p: SharedString), app, ui.as_weak(), |vm, ui, p| vm.export_to(&p));
    bind!(on_do_new_list, (n: SharedString), app, ui.as_weak(), |vm, ui, n| {
        vm.set_new_list_kind(ui.get_new_list_kind());
        vm.new_list(&n);
    });

    // Start and schedules: a save that cannot be undone went through the dialog (R19, R21, R31).
    bind!(on_start_now, (), app, ui.as_weak(), |vm, ui| vm.start_now());
    bind!(on_start_test, (), app, ui.as_weak(), |vm, ui| vm.start_test());
    bind!(on_do_new_schedule, (), app, ui.as_weak(), |vm, ui| {
        vm.add_schedule(end_choice_from(ui.get_end_mode()));
    });

    // The confirm dialog (R19): Yes sends the waiting save, Cancel none.
    bind!(on_confirm, (), app, ui.as_weak(), |vm, ui| vm.confirm());
    bind!(on_cancel, (), app, ui.as_weak(), |vm, ui| vm.cancel());
}
