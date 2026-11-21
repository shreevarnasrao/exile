#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! lockdown: the Slint window of T16 (R34, R42, R50). It decides nothing: the view-model keeps the
//! state, and the backend sends the `ipc::Request` values on the pipe. `--fake` picks the
//! in-memory backend, for tests and screenshots; `--screenshot <dir>` saves one picture of each
//! tab and stops (T16B 8). Every save that cannot be undone waits for the
//! confirm dialog (R19). The tabs sit in the R42 order; Start now stays reachable in 3 clicks,
//! and every control is reachable with Tab (R50).

mod backend;
mod dialogs;
mod icons;
mod installed;
mod notices;
mod resolve;
mod vm;

slint::include_modules!();

use std::{
    cell::RefCell,
    path::PathBuf,
    rc::Rc,
    sync::{Arc, Mutex},
};

use lockdown_core::model::{
    AppEntry, AppList, BlockAction, Breaks, EndRule, ListKind, Repeat, Schedule, Settings, State,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::backend::{
    list_row, next_start, sched_row, time_left, Backend, FakeBackend, PipeBackend,
};
use crate::vm::{friendly, friendly_date, AppVM, CONFIRM_TEXT};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // R38: the service plus the UI must stay under 80 MB. On the Windows laptop (release
    // lockdown.exe --fake, 19 Nov) the default OpenGL femtovg path took a working set of
    // 68-74 MB and 297 ms CPU to start; winit-software took 22.5 MB and 47-62 ms. So the
    // software renderer is the default. This runs before any Slint call, for the window and
    // for --background and --screenshot alike. SLINT_BACKEND still wins when the user set it,
    // and a failed select() only falls back to Slint's default; it never stops the start.
    if std::env::var_os("SLINT_BACKEND").is_none() {
        if let Err(e) = slint::BackendSelector::new()
            .backend_name("winit".into())
            .renderer_name("software".into())
            .select()
        {
            eprintln!("slint: software renderer unavailable ({e}); using the default backend");
        }
    }
    let mut fake = false;
    let mut background = false;
    let mut screenshot: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--fake" => fake = true,
            "--background" => background = true,
            // The apps Add apps would show, one `name<TAB>path` line each, then the end.
            "--list-apps" => {
                for a in installed::scan() {
                    println!("{}\t{}", a.name, a.path);
                }
                return Ok(());
            }
            "--screenshot" => {
                let Some(dir) = args.next() else {
                    return Err("--screenshot needs a directory".into());
                };
                screenshot = Some(PathBuf::from(dir));
            }
            _ => {}
        }
    }
    if let Some(dir) = screenshot {
        return run_screenshots(&dir);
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
    app.borrow_mut().os_notices = notices::claim_os_notices();
    {
        // The window opens on Status while a block runs, else on New block.
        let mut vm = app.borrow_mut();
        vm.refresh();
        vm.follow_last_block();
        let running = vm
            .status
            .as_ref()
            .is_some_and(|st| !st.enforcing_ids.is_empty() || !st.in_break_ids.is_empty());
        // New block is one page; with no list yet it starts with the first list's form.
        let tab = if running { 6 } else { 4 };
        vm.open_tab(tab);
    }
    // The installed apps for the Add apps picker: found once, off the window's thread, so the
    // window opens at once and the list is ready by the time the user asks for it.
    let found: Arc<Mutex<Option<Vec<installed::FoundApp>>>> = Arc::new(Mutex::new(None));
    if fake {
        app.borrow_mut().installed = Some(demo_apps());
    } else {
        let found = found.clone();
        std::thread::spawn(move || {
            let apps = installed::scan();
            if let Ok(mut f) = found.lock() {
                *f = Some(apps);
            }
        });
    }
    let ui = LockdownUI::new()?;
    store(&app, &ui);
    wire(&app, &ui);
    let scan_timer = slint::Timer::default();
    {
        let app = app.clone();
        let ui_weak = ui.as_weak();
        scan_timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_millis(250),
            move || {
                let Some(apps) = found.lock().ok().and_then(|mut f| f.take()) else {
                    return;
                };
                let Some(ui) = ui_weak.upgrade() else { return };
                if let Ok(mut vm) = app.try_borrow_mut() {
                    vm.installed = Some(apps);
                } else if let Ok(mut f) = found.lock() {
                    // The window is busy: try again on the next tick.
                    *f = Some(apps);
                    return;
                }
                store(&app, &ui);
            },
        );
    }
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
    vm.os_notices = notices::claim_os_notices();
    loop {
        vm.poll();
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

/// `--fake --screenshot <dir>` (T16B 8): the demo data goes into the FakeBackend, then the run
/// opens each of the seven tabs and saves `<dir>/<nn>-<tab>.png` from Slint's
/// `Window::take_snapshot`, and the process ends at 0. The shots run as a one-shot timer inside
/// the event loop, so the window of the test VM (xvfb-run) sits open by then; `take_snapshot`
/// renders offscreen, so no paint event is waited for. Any failure ends the run with an error,
/// never with a half-circle of "it worked".
fn run_screenshots(dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    let backend: Box<dyn Backend> = Box::new(FakeBackend {
        time_ok: true,
        blocked: vec![
            lockdown_core::ipc::BlockedApp {
                name: "steam.exe".into(),
                path: r"C:\Program Files (x86)\Steam\steam.exe".into(),
                at: now_millis() - 4 * 60_000,
            },
            lockdown_core::ipc::BlockedApp {
                name: "game.exe".into(),
                path: r"C:\apps\game.exe".into(),
                at: now_millis() - 11 * 60_000,
            },
        ],
        ..Default::default()
    });
    // AppVM::new copies the demo state into the fake, so the poll answers with the demo data
    // and the Status tab shows the running block, the schedule, and the frozen app.
    let app: App = Rc::new(RefCell::new(AppVM::new(backend, demo_state())));
    app.borrow_mut().installed = Some(demo_apps());
    // The weekday checkboxes of the repeat picker sit open in the Schedules shot (R46).
    app.borrow_mut().set_repeat_kind(2);
    let ui = LockdownUI::new()?;
    store(&app, &ui);
    wire(&app, &ui);
    app.borrow_mut().poll();
    store(&app, &ui);
    ui.show()?;
    let timer = slint::Timer::default();
    let failure: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    {
        let app = app.clone();
        let weak = ui.as_weak();
        let failure = failure.clone();
        let dir = dir.to_path_buf();
        timer.start(
            slint::TimerMode::SingleShot,
            std::time::Duration::from_millis(120),
            move || {
                let Some(ui) = weak.upgrade() else { return };
                for (i, (_, title)) in crate::vm::TABS.iter().enumerate() {
                    {
                        let mut vm = app.borrow_mut();
                        vm.open_tab(i as i32);
                    }
                    store(&app, &ui);
                    let shot = match ui.window().take_snapshot() {
                        Ok(shot) => shot,
                        Err(e) => {
                            *failure.borrow_mut() = Some(format!("tab {title}: {e}"));
                            break;
                        }
                    };
                    let mut file = dir.clone();
                    file.push(format!("{i:02}-{}.png", title.to_lowercase()));
                    if let Err(e) = write_png(&file, &shot) {
                        *failure.borrow_mut() = Some(format!("{}: {e}", file.display()));
                        break;
                    }
                }
                // The Add apps picker, open on the Block page with two apps ticked.
                if failure.borrow().is_none() {
                    {
                        let mut vm = app.borrow_mut();
                        vm.open_tab(4);
                        vm.open_picker();
                        vm.toggle_pick(1);
                        vm.toggle_pick(5);
                    }
                    store(&app, &ui);
                    let file = dir.join("07-add-apps.png");
                    let saved = ui
                        .window()
                        .take_snapshot()
                        .map_err(|e| e.to_string())
                        .and_then(|shot| write_png(&file, &shot).map_err(|e| e.to_string()));
                    if let Err(e) = saved {
                        *failure.borrow_mut() = Some(format!("{}: {e}", file.display()));
                    }
                }
                let _ = ui.hide();
            },
        );
    }
    ui.run()?;
    if let Some(e) = failure.borrow_mut().take() {
        return Err(e.into());
    }
    Ok(())
}

/// One PNG out of a snapshot buffer: 8-bit RGBA, with the `png` crate (T16B 8).
fn write_png(
    path: &std::path::Path,
    shot: &slint::SharedPixelBuffer<slint::Rgba8Pixel>,
) -> Result<(), Box<dyn std::error::Error>> {
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut out = png::Encoder::new(file, shot.width(), shot.height());
    out.set_color(png::ColorType::Rgba);
    out.set_depth(png::BitDepth::Eight);
    let mut writer = out.write_header()?;
    writer.write_image_data(shot.as_bytes())?;
    Ok(())
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The installed apps of `--fake` and the screenshots: no scan of the real computer.
fn demo_apps() -> Vec<installed::FoundApp> {
    [
        (
            "Discord",
            r"C:\Users\me\AppData\Local\Discord\app-1.0\Discord.exe",
        ),
        (
            "Google Chrome",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ),
        ("Notepad", r"C:\Windows\System32\notepad.exe"),
        (
            "Spotify",
            r"C:\Users\me\AppData\Roaming\Spotify\Spotify.exe",
        ),
        ("Steam", r"C:\Program Files (x86)\Steam\steam.exe"),
        (
            "T3 Code",
            r"C:\Users\me\AppData\Local\Programs\T3 Code\T3 Code.exe",
        ),
        (
            "Visual Studio Code",
            r"C:\Users\me\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        ),
        ("VLC media player", r"C:\Program Files\VideoLAN\VLC\vlc.exe"),
        (
            "WhatsApp",
            r"C:\Program Files\WindowsApps\WhatsApp\WhatsApp.exe",
        ),
    ]
    .into_iter()
    .map(|(name, path)| installed::FoundApp {
        name: name.into(),
        path: path.into(),
        icon: None,
    })
    .collect()
}

/// The demo data of `--fake`, and of the screenshots (T16B 8): two lists, a running block, a
/// repeating schedule, and a schedule with one break. The times sit around now, so every tab
/// shows live rows; the tips of the trusted time come from `last_trusted`.
fn demo_state() -> State {
    let now = now_millis();
    const MIN: i64 = 60_000;
    const DAY: i64 = 86_400_000;
    let app = |name: &str| AppEntry {
        path: format!("C:\\apps\\{name}"),
        name: name.into(),
        original_filename: None,
        product_name: None,
        sha256: None,
        size: None,
    };
    State {
        generation: 3,
        settings: Settings {
            chrome_allowed: vec![app("chrome.exe")],
            ..Settings::default()
        },
        lists: vec![
            AppList {
                id: "l-focus".into(),
                name: "Focus".into(),
                kind: ListKind::Block,
                apps: vec![app("game.exe"), app("chrome.exe")],
            },
            AppList {
                id: "l-only".into(),
                name: "Only these".into(),
                kind: ListKind::Allow,
                apps: vec![app("code.exe")],
            },
            AppList {
                id: "l-deep".into(),
                name: "Deep work".into(),
                kind: ListKind::Block,
                apps: vec![app("solitaire.exe")],
            },
        ],
        schedules: vec![
            // The break demo (R9): 27 minutes into a 25-and-5 span, so the Status tab shows
            // the In break row at screenshot time.
            Schedule {
                id: "s-pause".into(),
                list_id: "l-deep".into(),
                start: now - 27 * MIN,
                end: EndRule::At {
                    end: now + 90 * MIN,
                },
                repeat: None,
                breaks: Some(Breaks {
                    work_min: 25,
                    break_min: 5,
                }),
                test_mode: false,
                cancelled: false,
                allowance_min: None,
                intention: None,
            },
            // The running block (R16): it started 15 minutes ago and ends 45 minutes from now.
            Schedule {
                id: "s-run".into(),
                list_id: "l-focus".into(),
                start: now - 15 * MIN,
                end: EndRule::At {
                    end: now + 45 * MIN,
                },
                repeat: None,
                breaks: None,
                test_mode: false,
                cancelled: false,
                allowance_min: Some(15),
                intention: None,
            },
            // The repeating schedule (R46): every weekday until four weeks from today.
            Schedule {
                id: "s-week".into(),
                list_id: "l-focus".into(),
                start: now + 2 * 60 * MIN,
                end: EndRule::At {
                    end: now + 2 * 60 * MIN + 90 * MIN,
                },
                repeat: Some(Repeat::Weekdays {
                    days: vec![0, 1, 2, 3, 4],
                    until: now + 28 * DAY,
                }),
                breaks: None,
                test_mode: false,
                cancelled: false,
                allowance_min: None,
                intention: None,
            },
            // One break (R9): the allow list runs with 25 minutes of work and 5 of break, so the
            // Status tab shows the frozen app with its Restart button (R32).
            Schedule {
                id: "s-brk".into(),
                list_id: "l-only".into(),
                start: now - 5 * MIN,
                end: EndRule::At {
                    end: now + 3 * 60 * MIN,
                },
                repeat: None,
                breaks: Some(Breaks {
                    work_min: 25,
                    break_min: 5,
                }),
                test_mode: false,
                cancelled: false,
                allowance_min: None,
                intention: None,
            },
        ],
        recent: vec![app("code.exe"), app("game.exe")],
        last_trusted: Some(now),
        allowance_use: Vec::new(),
    }
}

/// The action of a block from the Settings box: minimize, or close (R12).
fn action_from(i: i32) -> BlockAction {
    if i >= 1 {
        BlockAction::Close
    } else {
        BlockAction::Minimize
    }
}

thread_local! {
    // The app icons as window images, by program file, so each icon is read and copied once.
    static ICONS: RefCell<std::collections::HashMap<String, slint::Image>> =
        RefCell::new(std::collections::HashMap::new());
}

/// The icon of the program file `path`: the one the scan read, else the file's own (Windows),
/// else an empty image, and the row shows the app's first letter.
fn app_image(vm: &AppVM, path: &str, icon: Option<&icons::Icon>) -> slint::Image {
    let key = if cfg!(windows) {
        path.to_lowercase()
    } else {
        path.to_string()
    };
    if let Some(img) = ICONS.with(|c| c.borrow().get(&key).cloned()) {
        return img;
    }
    let found = icon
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
                    .and_then(|a| a.icon.as_deref().cloned())
            })
        })
        .or_else(|| icons::of_file(path));
    let img = found
        .map(|i| {
            slint::Image::from_rgba8(
                slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&i.rgba, i.w, i.h),
            )
        })
        .unwrap_or_default();
    // No icon before the scan ends may still come from the scan, so only then is it final.
    if img.size().width > 0 || vm.installed.is_some() {
        ICONS.with(|c| c.borrow_mut().insert(key, img.clone()));
    }
    img
}

/// The one-way store: view-model into the window, after every change. A time goes through `ist`
/// (R13) only when it exists.
fn store(app: &App, ui: &LockdownUI) {
    let vm = app.borrow();
    let s = &vm.state;
    let use_24h = s.settings.use_24h;

    // The R42 tab titles are fixed in the window's TabWidget; only the picked index rides here.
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
    ui.set_notify_app_blocked(s.settings.notify_app_blocked);
    // Linux dialogs go through the desktop portal, which only a desktop session has.
    ui.set_has_dialogs(
        cfg!(windows)
            || (cfg!(target_os = "linux")
                && std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|d| !d.is_empty())),
    );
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
                let n = l.apps.len();
                ListRow {
                    name: name.into(),
                    kind: format!("{kind} list, {n} app{}", if n == 1 { "" } else { "s" }).into(),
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
    ui.set_app_model(ModelRc::from(Rc::new(VecModel::from(
        vm.selected_list()
            .map(|l| l.apps.clone())
            .unwrap_or_default()
            .into_iter()
            .map(|e| {
                let label = crate::vm::entry_label(&e);
                AppRow {
                    initial: label
                        .chars()
                        .next()
                        .map(|c| c.to_uppercase().to_string())
                        .unwrap_or_default()
                        .into(),
                    name: label.into(),
                    icon: app_image(&vm, &e.path, None),
                    path: e.path.clone().into(),
                }
            })
            .collect::<Vec<AppRow>>(),
    ))));
    // The Add apps picker: the installed apps that match the search, and the ticked count.
    ui.set_picker_open(vm.picker_open);
    ui.set_picker_loading(vm.installed.is_none());
    ui.set_picker_query(vm.picker_query.clone().into());
    ui.set_picker_ticked(vm.picker_ticked.len() as i32);
    if vm.picker_open {
        ui.set_picker_rows(ModelRc::from(Rc::new(VecModel::from(
            vm.picker_rows()
                .into_iter()
                .map(|r| PickRow {
                    initial: r
                        .name
                        .chars()
                        .next()
                        .map(|c| c.to_uppercase().to_string())
                        .unwrap_or_default()
                        .into(),
                    icon: app_image(&vm, &r.path, r.icon.as_deref()),
                    name: r.name.into(),
                    path: r.path.into(),
                    ticked: r.ticked,
                    on_list: r.on_list,
                })
                .collect::<Vec<PickRow>>(),
        ))));
    }
    // The recent apps of the last session as the picker's rows (R3, issue 6 of UX round 2).
    ui.set_recent_apps(ModelRc::from(Rc::new(VecModel::from(
        vm.recent_labels()
            .iter()
            .map(|l| SharedString::from(l.clone()))
            .collect::<Vec<SharedString>>(),
    ))));
    // The chosen list's kind in words (issue 7 of UX round 1): what the list does.
    ui.set_chosen_kind(
        match vm.selected_list().map(|l| l.kind) {
            Some(ListKind::Allow) => "Allow list: during a block only these apps can run",
            Some(ListKind::Block) => "Block list: during a block these apps cannot run",
            None => "",
        }
        .to_string()
        .into(),
    );
    // The rename field holds the list's name; it is filled again only when the chosen list
    // changes, so the poll never wipes what the user types.
    let chosen = vm
        .selected_list()
        .map(|l| l.name.clone())
        .unwrap_or_default();
    if ui.get_chosen_name().as_str() != chosen {
        ui.set_rename_text(chosen.clone().into());
        ui.set_chosen_name(chosen.into());
    }

    // Duration tab: the Breaks minutes (R9) and the defaults of every new block (issue 2 of
    // UX round 3); a change to a default fills both forms' Ends rows in the view-model.
    ui.set_work_min(vm.work_min.clone().into());
    ui.set_break_min(vm.break_min.clone().into());
    ui.set_break_mode(vm.break_mode as i32);
    ui.set_allowance_min(vm.allowance_min.clone().into());
    ui.set_preset_minutes(vm.preset_minutes());
    ui.set_duration_lasts_h(vm.def_lasts_h.clone().into());
    ui.set_duration_lasts_m(vm.def_lasts_m.clone().into());
    ui.set_duration_end_kind(vm.def_end_kind as i32);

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
    // The Ends row of Start now (issue 1 of UX round 3).
    ui.set_start_end_kind(vm.start_end_kind as i32);
    ui.set_start_lasts_h(vm.start_lasts_h.clone().into());
    ui.set_start_lasts_m(vm.start_lasts_m.clone().into());
    ui.set_start_end_date(vm.start_end_date.clone().into());
    ui.set_start_end_time(vm.start_end_time.clone().into());

    // The clock the live answers hold now at: the trusted one when it exists (R12, R35),
    // else the wall clock of this machine.
    let now = match &vm.status {
        Some(st) => st.trusted_now.unwrap_or_else(now_millis),
        None => now_millis(),
    };
    // Schedules tab: the saved schedules as a table (R16, R18, issue 5 of UX round 1). A time
    // goes through vm::friendly (R13, issue 3 of UX round 2).
    ui.set_sched_model(ModelRc::from(Rc::new(VecModel::from(
        s.schedules
            .iter()
            .map(|sc| {
                let (list, starts, ends, repeats, state) =
                    sched_row(sc, &s.lists, &friendly, &friendly_date, use_24h, now);
                SchedRow {
                    list: list.into(),
                    starts: starts.into(),
                    ends: ends.into(),
                    repeats: repeats.into(),
                    state: state.into(),
                }
            })
            .collect::<Vec<SchedRow>>(),
    ))));
    // The Schedules form picker (issue 5) and the two summary lines (issue 4, issue 5):
    // exactly what Start now and New schedule will do.
    ui.set_schedule_list_index(vm.schedule_list_index as i32);
    ui.set_sched_date(vm.sched_date.clone().into());
    ui.set_sched_time(vm.sched_time.clone().into());
    ui.set_start_summary(vm.start_summary_text().into());
    ui.set_start_heading(vm.start_heading().into());
    ui.set_start_apps(ModelRc::from(Rc::new(VecModel::from(
        vm.start_apps()
            .into_iter()
            .map(SharedString::from)
            .collect::<Vec<SharedString>>(),
    ))));
    ui.set_start_until(vm.start_until_text().into());
    ui.set_start_warning(vm.start_warning().into());
    ui.set_start_breaks(vm.breaks_line().trim().to_string().into());
    ui.set_schedule_summary(vm.schedule_summary_text().into());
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

    // Status tab: the banners (R35, R22), the active blocks as rows, the trusted time (R14).
    ui.set_notice_rows(ModelRc::from(Rc::new(VecModel::from(
        vm.notice_rows()
            .into_iter()
            .map(|(text, at)| BlockedRow {
                name: text.into(),
                path: SharedString::new(),
                at: at.into(),
            })
            .collect::<Vec<BlockedRow>>(),
    ))));
    // The apps the enforcing allow lists froze, each with a Restart button (R32).
    ui.set_enforcing_apps(ModelRc::from(Rc::new(VecModel::from(
        vm.enforcing_apps
            .iter()
            .map(|(label, _)| SharedString::from(label.clone()))
            .collect::<Vec<SharedString>>(),
    ))));
    let (locked, time_ok, trusted, tampered) = match &vm.status {
        Some(st) => (
            st.locked,
            st.time_ok,
            st.trusted_now
                .map_or_else(|| "unknown yet".to_string(), |t| friendly(t, now, use_24h)),
            st.tampered,
        ),
        None => (false, false, "unknown yet".to_string(), false),
    };
    let testing = !locked
        && vm.status.as_ref().is_some_and(|st| {
            st.enforcing_ids.iter().any(|id| {
                st.state
                    .schedules
                    .iter()
                    .any(|s| s.id == *id && s.test_mode && !s.cancelled)
            })
        });
    ui.set_status_row(StatusRow {
        locked,
        testing,
        trusted: trusted.into(),
        time_ok,
        time_label: vm.time_words().into(),
        tampered,
        tampered_text: vm.tampered_banner().unwrap_or_default().into(),
        locked_text: vm.locked_banner().unwrap_or_default().into(),
    });

    // The active rows (issue 8 of UX round 1): every schedule the status holds now, enforcing
    // ones first and the in-break ones after (a block in a break is still active), each with
    // its end and the time left. A schedule appears once, under its own list's name.
    let mut rows: Vec<BlockRow> = Vec::new();
    let mut scheduled: Vec<SharedString> = Vec::new();
    if let Some(st) = &vm.status {
        let now = st.trusted_now.unwrap_or_else(now_millis);
        let mut ids: Vec<&str> = Vec::new();
        for id in st.enforcing_ids.iter().chain(st.in_break_ids.iter()) {
            if !ids.contains(&id.as_str()) {
                ids.push(id.as_str());
            }
        }
        for id in &ids {
            let Some(sc) = st.state.schedules.iter().find(|sc| sc.id == *id) else {
                continue;
            };
            let (ends, left) = match &sc.end {
                EndRule::At { end } => (friendly(*end, now, use_24h), time_left(*end, now)),
                EndRule::UntilRestart { .. } => ("until restart".to_string(), String::new()),
            };
            rows.push(BlockRow {
                name: crate::notices::label(&st.state, id).into(),
                ends: ends.into(),
                left: left.into(),
                in_break: st.in_break_ids.iter().any(|bid| bid == *id),
                is_test: sc.test_mode,
            });
        }
        // The scheduled rows (issue 8): the next start of every schedule that is not holding
        // now and has not ended.
        for sc in &st.state.schedules {
            if st.enforcing_ids.contains(&sc.id) || st.in_break_ids.contains(&sc.id) {
                continue;
            }
            if lockdown_core::schedule::has_ended(sc, now, "") {
                continue;
            }
            if let Some(ns) = next_start(sc, now) {
                scheduled.push(
                    format!(
                        "{}, starts {}",
                        crate::notices::label(&st.state, &sc.id),
                        friendly(ns, now, use_24h)
                    )
                    .into(),
                );
            }
        }
    }
    ui.set_block_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    ui.set_allow_rows(ModelRc::from(Rc::new(VecModel::from(
        vm.allowance_rows()
            .into_iter()
            .map(|(name, left, running, can_start)| AllowRow {
                name: name.into(),
                left: left.into(),
                running,
                can_start,
            })
            .collect::<Vec<AllowRow>>(),
    ))));
    ui.set_blocked_rows(ModelRc::from(Rc::new(VecModel::from(
        vm.blocked_rows()
            .into_iter()
            .map(|(name, path, at)| BlockedRow {
                name: name.into(),
                path: path.into(),
                at: at.into(),
            })
            .collect::<Vec<BlockedRow>>(),
    ))));
    ui.set_scheduled_next(ModelRc::from(Rc::new(VecModel::from(scheduled))));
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
    ui.on_restart_app(on1_i32(app, ui, |vm, _ui, i| {
        vm.restart_app(i.clamp(0, 1000) as usize)
    }));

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
        s.notify_app_blocked = ui.get_notify_app_blocked();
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

    // The start date and time of the Schedules form (issue 5 of UX round 1), and its own
    // end: the Lasts, Ends at, and Until-restart fields (issue 1 of UX round 2).
    ui.on_sched_date_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_sched_date(s.to_string())
    }));
    ui.on_sched_time_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_sched_time(s.to_string())
    }));
    ui.on_sched_end_changed(on1_i32(app, ui, |vm, _ui, i| vm.set_sched_end_kind(i)));
    ui.on_sched_lasts_h_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_sched_lasts_h(s.to_string())
    }));
    ui.on_sched_lasts_m_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_sched_lasts_m(s.to_string())
    }));
    ui.on_sched_end_date_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_sched_end_date(s.to_string())
    }));
    ui.on_sched_end_time_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_sched_end_time(s.to_string())
    }));
    ui.on_work_min_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_breaks(s.to_string(), vm.break_min.clone())
    }));
    ui.on_break_min_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_breaks(vm.work_min.clone(), s.to_string())
    }));
    // The Duration tab's defaults (issue 2 of UX round 3): one change fills both Ends rows.
    ui.on_duration_lasts_h_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_def_lasts_h(s.to_string())
    }));
    ui.on_duration_lasts_m_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_def_lasts_m(s.to_string())
    }));
    ui.on_duration_end_changed(on1_i32(app, ui, |vm, _ui, i| vm.set_def_end_kind(i)));
    // The Ends row of Start now (issue 1 of UX round 3): the kind switch and the fields of
    // each kind, the same shape the Schedules form's row has.
    ui.on_start_end_changed(on1_i32(app, ui, |vm, _ui, i| vm.set_start_end_kind(i)));
    ui.on_start_lasts_h_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_start_lasts_h(s.to_string())
    }));
    ui.on_start_lasts_m_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_start_lasts_m(s.to_string())
    }));
    ui.on_start_end_date_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_start_end_date(s.to_string())
    }));
    ui.on_start_end_time_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_start_end_time(s.to_string())
    }));
    ui.on_list_picked(on1_i32(app, ui, |vm, _ui, i| vm.pick_list(i)));
    ui.on_start_picked(on1_i32(app, ui, |vm, _ui, i| vm.set_start_list(i)));

    // Lists: the adds, the checkbox row, and New list (R3 to R6, R15); the service judges R20.
    // The Remove row of the Lists tab (issue 7): the app leaves the chosen list. The service
    // judges whether the edit is stricter or looser (R20, R22).
    ui.on_remove_app(on1_i32(app, ui, |vm, _ui, i| {
        vm.remove_app(i.clamp(0, 512) as usize)
    }));
    ui.on_add_recent_app(on0(app, ui, |vm, _ui| vm.add_recent_app()));
    // The recent-apps picker (R3, issue 6 of UX round 2): the chosen row rides the index.
    ui.on_recent_picked(on1_i32(app, ui, |vm, _ui, i| vm.set_recent_index(i)));
    ui.on_add_exe(on1_str(app, ui, |vm, _ui, p| vm.add_exe_path(&p)));
    ui.on_do_import(on1_str(app, ui, |vm, _ui, p| vm.import_from(&p)));
    ui.on_do_export(on1_str(app, ui, |vm, _ui, p| vm.export_to(&p)));
    ui.on_do_new_list(on2_str(app, ui, |vm, _ui, n, k| {
        vm.set_new_list_kind(k);
        vm.new_list(&n);
    }));

    // Start and schedules: a save that cannot be undone waits for the dialog (R19, R21, R31).
    ui.on_start_now(on0(app, ui, |vm, _ui| vm.start_now()));
    // Test mode rides the Start tab's Lasts fields (issue 1 of UX round 3); start_test
    // clamps the total into its 5 to 10 minutes (R31).
    ui.on_start_test(on0(app, ui, |vm, _ui| {
        vm.start_test(vm.start_lasts_minutes().unwrap_or(25));
    }));
    ui.on_do_new_schedule(on0(app, ui, |vm, ui| {
        vm.set_schedule_list_index(ui.get_schedule_list_index());
        vm.new_schedule();
    }));

    // The repeat picker of the Schedules tab (R46).
    ui.on_repeat_kind_changed(on1_i32(app, ui, |vm, _ui, i| vm.set_repeat_kind(i)));
    ui.on_repeat_until_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_repeat_until(s.to_string())
    }));
    ui.on_day_toggled(on2(app, ui, |vm, _ui, i, on| {
        vm.set_repeat_day(i as usize, on)
    }));

    // The new controls: add by name, the native file dialogs, rename and delete, the
    // Breaks choice, the Duration presets, the date picker, and the allowance buttons.
    ui.on_add_by_name(on1_str(app, ui, |vm, ui, p| {
        vm.add_by_name(&p);
        if vm.message.is_none() {
            ui.set_exe_path("".into());
        }
    }));
    ui.on_browse_app(on0(app, ui, |vm, _ui| vm.open_picker()));
    ui.on_picker_close(on0(app, ui, |vm, _ui| vm.close_picker()));
    ui.on_picker_search(on1_str(app, ui, |vm, _ui, q| {
        vm.set_picker_query(q.to_string())
    }));
    ui.on_picker_toggle(on1_i32(app, ui, |vm, _ui, i| {
        vm.toggle_pick(i.clamp(0, 100_000) as usize)
    }));
    ui.on_picker_add(on0(app, ui, |vm, _ui| vm.add_picked()));
    // The picker's way out for a program it did not find: the system's file dialog.
    ui.on_picker_browse(on0(app, ui, |vm, _ui| {
        if let Some(p) = dialogs::pick_app("Add an app to the list") {
            vm.close_picker();
            vm.add_exe_path(&p);
        }
    }));
    ui.on_browse_chrome(on0(app, ui, |vm, _ui| {
        if let Some(p) = dialogs::pick_app("Pick the chrome.exe to allow") {
            vm.add_chrome(&p);
        }
    }));
    ui.on_browse_import(on0(app, ui, |vm, _ui| {
        if let Some(p) = dialogs::pick_list_file() {
            vm.import_from(&p);
        }
    }));
    ui.on_browse_export(on0(app, ui, |vm, _ui| {
        let name = vm
            .selected_list()
            .map(|l| l.name.clone())
            .unwrap_or_else(|| "list".to_string());
        if let Some(p) = dialogs::save_list_file(&name) {
            vm.export_to(&p);
        }
    }));
    ui.on_rename_list(on1_str(app, ui, |vm, _ui, n| vm.rename_list(&n)));
    ui.on_delete_list(on0(app, ui, |vm, _ui| vm.delete_list()));
    ui.on_break_mode_changed(on1_i32(app, ui, |vm, _ui, i| vm.set_break_mode(i)));
    ui.on_allowance_min_changed(on1_str(app, ui, |vm, _ui, s| {
        vm.set_allowance_min(s.to_string())
    }));
    ui.on_preset_picked(on1_i32(app, ui, |vm, _ui, m| vm.set_preset(m)));
    ui.on_date_picked({
        let app = app.clone();
        let weak = ui.as_weak();
        move |target, y, m, d| {
            let Some(ui) = weak.upgrade() else { return };
            {
                let Ok(mut vm) = app.try_borrow_mut() else {
                    return;
                };
                let s = format!("{y:04}-{m:02}-{d:02}");
                match target.as_str() {
                    "start-end" => vm.set_start_end_date(s),
                    "sched-start" => vm.set_sched_date(s),
                    "sched-end" => vm.set_sched_end_date(s),
                    "repeat-until" => vm.set_repeat_until(s),
                    _ => {}
                }
            }
            store(&app, &ui);
        }
    });
    ui.on_end_test(on0(app, ui, |vm, _ui| vm.end_tests()));
    ui.on_start_allowance(on1_i32(app, ui, |vm, _ui, i| {
        vm.start_allowance(i.clamp(0, 1000) as usize)
    }));
    ui.on_stop_allowance(on1_i32(app, ui, |vm, _ui, i| {
        vm.stop_allowance(i.clamp(0, 1000) as usize)
    }));

    // The confirm dialog (R19): Yes sends the waiting save, Cancel none.
    ui.on_confirm(on0(app, ui, |vm, _ui| {
        vm.confirm();
        vm.poll();
    }));
    ui.on_cancel(on0(app, ui, |vm, _ui| vm.cancel()));
}
