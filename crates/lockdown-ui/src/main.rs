//! lockdown: the Slint window of T16 (R34, R42, R50). It decides nothing: the view-model keeps the
//! state, and the backend sends the `ipc::Request` values on the pipe. `--fake` picks the
//! in-memory backend, for tests and screenshots. Every save that cannot be undone waits for the
//! confirm dialog (R19). The tabs sit in the R42 order; Start now stays reachable in 3 clicks,
//! and every control is reachable with Tab (R50).

mod backend;
mod notices;
mod vm;

slint::include_modules!();

use std::{cell::RefCell, rc::Rc};

use lockdown_core::model::{
    AppEntry, AppList, BlockAction, EndRule, ListKind, Schedule, Settings, State,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::backend::{list_row, sched_row, Backend, FakeBackend, PipeBackend};
use crate::vm::{end_choice_from, show_time, tab_titles, AppVM, CONFIRM_TEXT};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut fake = false;
    let mut background = false;
    for a in std::env::args().skip(1) {
        match a.as_str() {
            "--fake" => fake = true,
            "--background" => background = true,
            _ => {}
        }
    }
    if background {
        return run_background(fake);
    }
    let backend: Box<dyn Backend> = if fake {
        Box::new(FakeBackend::default())
    } else {
        // The window opens even when the service is down (R37): the lazy pipe retries with
        // every 2 s poll and the banner says so.
        Box::new(PipeBackend::new())
    };
    let state = if fake { demo_state() } else { State::default() };
    let app = Rc::new(RefCell::new(AppVM::new(backend, state)));
    let ui = LockdownUI::new()?;
    store(&app, &ui);
    wire(&app, &ui);
    // The 2 s poll (R14, R37): a new status becomes notices and a fresh Status tab. The map is
    // the only place that sends GetStatus by itself (R34, R42).
    let timer = slint::Timer::default();
    {
        let app = app.clone();
        let ui_weak = ui.as_weak();
        timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_secs(2),
            move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                let Ok(mut vm) = app.try_borrow_mut() else {
                    return;
                };
                vm.poll();
                drop(vm);
                store(&app, &ui);
            },
        );
    }
    ui.run()?;
    Ok(())
}

type App = Rc<RefCell<AppVM>>;

/// `--background` (R14, R37): no window; the poll and its notices run until the process is
/// stopped. A pipe that stays down retries with the same 2 s cadence and never busy loops.
fn run_background(fake: bool) -> Result<(), Box<dyn std::error::Error>> {
    let backend: Box<dyn Backend> = if fake {
        Box::new(FakeBackend::default())
    } else {
        Box::new(PipeBackend::new())
    };
    let mut vm = AppVM::new(backend, State::default());
    loop {
        vm.poll();
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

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
    if i >= 1 {
        BlockAction::Close
    } else {
        BlockAction::Minimize
    }
}

/// The one-way store: view-model into the window, after every change. A time goes through `ist`
/// (R13) only when it exists.
fn store(app: &App, ui: &LockdownUI) {
    let vm = app.borrow();
    let s = &vm.state;
    let use_24h = s.settings.use_24h;

    ui.set_tab_titles(ModelRc::from(Rc::new(VecModel::from(
        tab_titles().map(SharedString::from).to_vec(),
    ))));
    ui.set_tab_index(vm.tab as i32);
    ui.set_confirm_shown(vm.confirm_needed());
    ui.set_confirm_text(vm.confirm_text().unwrap_or(CONFIRM_TEXT).into());
    ui.set_message(vm.message.clone().unwrap_or_default().into());
    // The pipe banner (R37): the standing text while the last call failed.
    ui.set_service_text(vm.service_message().unwrap_or_default().into());

    // Settings tab: the switches of model::Settings, and the action box (R10 to R14).
    ui.set_use_24h(s.settings.use_24h);
    ui.set_block_task_manager(s.settings.block_task_manager);
    ui.set_block_settings(s.settings.block_settings);
    ui.set_protection_on(s.settings.protection_on);
    ui.set_action_index(match s.settings.action {
        BlockAction::Minimize => 0,
        BlockAction::Close => 1,
    });
    ui.set_action_list(ModelRc::from(Rc::new(VecModel::from(vec![
        SharedString::from("Minimize"),
        SharedString::from("Close"),
    ]))));
    ui.set_notify_block_start(s.settings.notify_block_start);
    ui.set_notify_break_start(s.settings.notify_break_start);
    ui.set_notify_break_end(s.settings.notify_break_end);
    ui.set_notify_block_end(s.settings.notify_block_end);
    // Chrome (R28): the allowed paths, with one Remove button each; the add waits for the
    // service while locked.
    ui.set_service_locked(vm.locked());
    ui.set_chrome_paths(ModelRc::from(Rc::new(VecModel::from(
        s.settings
            .chrome_allowed
            .iter()
            .map(|c| SharedString::from(c.path.clone()))
            .collect::<Vec<SharedString>>(),
    ))));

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
        s.lists
            .iter()
            .map(|l| SharedString::from(l.name.clone()))
            .collect::<Vec<SharedString>>(),
    ))));
    // The kind of the next New list (R15): an allow list, or a block list.
    ui.set_list_kinds(ModelRc::from(Rc::new(VecModel::from(vec![
        SharedString::from("Allow list"),
        SharedString::from("Block list"),
    ]))));
    ui.set_new_list_kind(vm.new_list_kind as i32);
    ui.set_app_model(ModelRc::from(Rc::new(VecModel::from(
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
        s.lists
            .iter()
            .map(|l| SharedString::from(l.name.clone()))
            .collect::<Vec<SharedString>>(),
    ))));
    ui.set_start_minutes(vm.minutes.clone().into());

    // Schedules tab: start, end, repeat (R16, R18). A time goes through `ist` (R13).
    ui.set_sched_model(ModelRc::from(Rc::new(VecModel::from(
        s.schedules
            .iter()
            .map(|sc| {
                let (list, span, repeat) = sched_row(sc, &s.lists, &show_time, s.settings.use_24h);
                SchedRow {
                    list: list.into(),
                    span: span.into(),
                    repeat: repeat.into(),
                }
            })
            .collect::<Vec<SchedRow>>(),
    ))));
    // The repeat picker of the next schedule (R46): kind, last date, weekday checkboxes.
    ui.set_repeat_kind(vm.repeat_kind as i32);
    ui.set_repeat_until(vm.repeat_until.clone().into());
    ui.set_day_model(ModelRc::from(Rc::new(VecModel::from(
        vm.day_rows()
            .into_iter()
            .map(|(label, checked)| DayRow {
                label: label.into(),
                checked,
            })
            .collect::<Vec<DayRow>>(),
    ))));

    // Status tab: the banners (R35, R22), the active and scheduled blocks, the trusted time.
    ui.set_notice_text(vm.notice_lines.join("\n").into());
    // The apps the enforcing allow lists froze, each with a Restart button (R32).
    ui.set_enforcing_apps(ModelRc::from(Rc::new(VecModel::from(
        vm.enforcing_apps
            .iter()
            .map(|(label, _)| SharedString::from(label.clone()))
            .collect::<Vec<SharedString>>(),
    ))));
    let (locked, time_ok, in_break, trusted, tampered) = match &vm.status {
        Some(st) => (
            st.locked,
            st.time_ok,
            st.in_break_ids.len().to_string(),
            st.trusted_now
                .map_or_else(|| "unknown yet".to_string(), |t| show_time(t, use_24h)),
            st.tampered,
        ),
        None => (false, false, "none".to_string(), "unknown yet".to_string(), false),
    };
    ui.set_status_row(StatusRow {
        locked,
        trusted: trusted.into(),
        time_ok,
        time_label: vm.time_words().into(),
        tampered,
        tampered_text: vm.tampered_banner().unwrap_or_default().into(),
        locked_text: vm.locked_banner().unwrap_or_default().into(),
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
fn on0<F: Fn(&mut AppVM, &LockdownUI) + 'static>(
    app: &App,
    ui: &LockdownUI,
    act: F,
) -> Box<dyn Fn() + 'static> {
    let app = app.clone();
    let weak = ui.as_weak();
    Box::new(move || {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(mut vm) = app.try_borrow_mut() else {
            return;
        };
        act(&mut vm, &ui);
        drop(vm);
        store(&app, &ui);
    })
}

/// One callback with one int argument. The usize conversions run inside the actions.
fn on1_i32<F: Fn(&mut AppVM, &LockdownUI, i32) + 'static>(
    app: &App,
    ui: &LockdownUI,
    act: F,
) -> Box<dyn Fn(i32) + 'static> {
    let app = app.clone();
    let weak = ui.as_weak();
    Box::new(move |i| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(mut vm) = app.try_borrow_mut() else {
            return;
        };
        act(&mut vm, &ui, i);
        drop(vm);
        store(&app, &ui);
    })
}

/// One callback with one text argument: the paths, the names, and the minutes.
fn on1_str<F: Fn(&mut AppVM, &LockdownUI, SharedString) + 'static>(
    app: &App,
    ui: &LockdownUI,
    act: F,
) -> Box<dyn Fn(SharedString) + 'static> {
    let app = app.clone();
    let weak = ui.as_weak();
    Box::new(move |p| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(mut vm) = app.try_borrow_mut() else {
            return;
        };
        act(&mut vm, &ui, p);
        drop(vm);
        store(&app, &ui);
    })
}

/// One callback with a text and an index: the name and the kind of the new list.
fn on2_str<F: Fn(&mut AppVM, &LockdownUI, SharedString, i32) + 'static>(
    app: &App,
    ui: &LockdownUI,
    act: F,
) -> Box<dyn Fn(SharedString, i32) + 'static> {
    let app = app.clone();
    let weak = ui.as_weak();
    Box::new(move |n, k| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(mut vm) = app.try_borrow_mut() else {
            return;
        };
        act(&mut vm, &ui, n, k);
        drop(vm);
        store(&app, &ui);
    })
}

/// One callback with an index and a bool: one checkbox row changed (R3).
fn on2<F: Fn(&mut AppVM, &LockdownUI, i32, bool) + 'static>(
    app: &App,
    ui: &LockdownUI,
    act: F,
) -> Box<dyn Fn(i32, bool) + 'static> {
    let app = app.clone();
    let weak = ui.as_weak();
    Box::new(move |i, on| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(mut vm) = app.try_borrow_mut() else {
            return;
        };
        act(&mut vm, &ui, i, on);
        drop(vm);
        store(&app, &ui);
    })
}

/// The callbacks: one click becomes one `ipc::Request` through the view-model (R34, R42).
fn wire(app: &App, ui: &LockdownUI) {
    // Tabs (R42, R50): the bar picks a pane; the window opened on Start when a list existed.
    ui.on_tab_picked(on1_i32(app, ui, |vm, _ui, i| vm.open_tab(i)));

    // Status: one Restart row of the enforcing allow lists (R32).
    ui.on_restart_app(on1_i32(app, ui, |vm, _ui, i| vm.restart_app(i.clamp(0, 1000) as usize)));

    // Settings: the switches ride one UpdateSettings at the Save settings click (R10 to R14);
    // the service judges the loosening (R22).
    ui.on_save_settings(on0(app, ui, |vm, ui| {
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
    }));

    // The Chrome paths of the Settings tab (R28): one AllowChrome add, one removal per click.
    ui.on_add_chrome(on1_str(app, ui, |vm, ui, p| {
        ui.set_chrome_path("".into());
        vm.add_chrome(p.as_str());
    }));
    ui.on_remove_chrome(on1_i32(app, ui, |vm, _ui, i| {
        vm.remove_chrome(i.clamp(0, 1000) as usize)
    }));

    // The text fields of Duration, Breaks, and Start; and the picks (R7 to R9, R21).
    ui.on_timer_date_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_timer_date(s.to_string())
    }));
    ui.on_timer_time_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_timer_time(s.to_string())
    }));
    ui.on_work_min_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_breaks(s.to_string(), vm.break_min.clone())
    }));
    ui.on_break_min_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_breaks(vm.work_min.clone(), s.to_string())
    }));
    ui.on_start_minutes_changed(on1_str(app, ui, |vm, _ui, s| vm.set_minutes(s.to_string())));
    ui.on_end_picked(on1_i32(app, ui, |vm, _ui, i| vm.set_end_timer(i == 0)));
    ui.on_list_picked(on1_i32(app, ui, |vm, _ui, i| vm.pick_list(i)));
    ui.on_start_picked(on1_i32(app, ui, |vm, _ui, i| vm.set_start_list(i)));

    // Lists: the adds, the checkbox row, and New list (R3 to R6, R15); the service judges R20.
    ui.on_app_toggled(on2(app, ui, |vm, _ui, i, on| vm.toggle_app(i as usize, on)));
    ui.on_add_recent_app(on0(app, ui, |vm, _ui| vm.add_recent_app()));
    ui.on_add_exe(on1_str(app, ui, |vm, _ui, p| vm.add_exe_path(&p)));
    ui.on_do_import(on1_str(app, ui, |vm, _ui, p| vm.import_from(&p)));
    ui.on_do_export(on1_str(app, ui, |vm, _ui, p| vm.export_to(&p)));
    ui.on_do_new_list(on2_str(app, ui, |vm, _ui, n, k| {
        vm.set_new_list_kind(k);
        vm.new_list(&n);
    }));

    // Start and schedules: a save that cannot be undone waits for the dialog (R19, R21, R31).
    ui.on_start_now(on0(app, ui, |vm, _ui| vm.start_now()));
    ui.on_start_test(on0(app, ui, |vm, ui| {
        let minutes = ui.get_start_minutes().parse::<u32>().unwrap_or(25);
        vm.start_test(minutes);
    }));
    ui.on_do_new_schedule(on1_i32(app, ui, |vm, _ui, e| {
        vm.add_schedule(end_choice_from(e));
    }));

    // The repeat picker of the Schedules tab (R46).
    ui.on_repeat_kind_changed(on1_i32(app, ui, |vm, _ui, i| vm.set_repeat_kind(i)));
    ui.on_repeat_until_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_repeat_until(s.to_string())
    }));
    ui.on_day_toggled(on2(app, ui, |vm, _ui, i, on| vm.set_repeat_day(i as usize, on)));

    // The confirm dialog (R19): Yes sends the waiting save, Cancel none.
    ui.on_confirm(on0(app, ui, |vm, _ui| vm.confirm()));
    ui.on_cancel(on0(app, ui, |vm, _ui| vm.cancel()));
}
