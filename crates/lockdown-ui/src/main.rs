#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! lockdown: the Slint window of T16 (R34, R42, R50). It decides nothing: the view-model keeps
//! the state, and the backend sends the `ipc::Request` values on the pipe. `--fake` picks the
//! in-memory backend, for tests and screenshots; `--screenshot <dir>` saves one picture of
//! each page and state and stops (T16B 8); `--background` runs the notices, the tray and the
//! blocked-app card with no window; `--focus-again` opens on the confirm of the last block.
//!
//! No pipe call runs on the window's thread (spec addendum of 21 Nov 2026): the view-model
//! lives on one worker thread. A click sends the worker a job; after its jobs the worker
//! builds a snapshot (src/snapshot.rs) and posts it back to the window's event loop.

mod backend;
mod background;
mod demo;
mod dialogs;
mod focus;
mod icons;
mod installed;
mod minimize;
mod notices;
mod resolve;
mod selfcheck;
mod shots;
mod snapshot;
mod vm;

slint::include_modules!();

use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

use lockdown_core::model::{BlockAction, State};
use slint::ComponentHandle;

use crate::backend::{Backend, FakeBackend, PipeBackend};
use crate::snapshot::{IconCache, Snapshot};
use crate::vm::{AppVM, Tab};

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
    let mut focus_again = false;
    let mut screenshot: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--fake" => fake = true,
            "--background" => background = true,
            "--focus-again" => focus_again = true,
            // The Health check's test app: a copy of this program that only waits, with no
            // window, until the check's block closes it (or 2 minutes pass).
            "--probe" => {
                std::thread::sleep(Duration::from_secs(120));
                return Ok(());
            }
            // The Health section from a terminal: the live lines, then the check.
            "--self-check" => {
                let token = backend::read_token().map_err(|e| e.to_string())?;
                let mut client = lockdown_client::Client::connect(&token)
                    .map_err(|e| format!("the service does not answer: {e}"))?;
                let mut call =
                    |req: lockdown_core::ipc::Request| client.call(&req).map_err(|e| e.to_string());
                let status = match call(lockdown_core::ipc::Request::GetStatus) {
                    Ok(lockdown_core::ipc::Response::Status { status }) => Some(*status),
                    _ => None,
                };
                let window = match call(lockdown_core::ipc::Request::Health) {
                    Ok(lockdown_core::ipc::Response::Health {
                        window_reports,
                        window_report_age_ms,
                    }) => Some((window_reports, window_report_age_ms)),
                    _ => None,
                };
                let mut all_ok = true;
                for (ok, text) in selfcheck::live_lines(status.as_ref(), window) {
                    all_ok &= ok;
                    println!("{} {text}", if ok { "OK  " } else { "FAIL" });
                }
                let check = selfcheck::run(&mut call);
                all_ok &= check.ok;
                println!("{} {}", if check.ok { "OK  " } else { "FAIL" }, check.text);
                std::process::exit(if all_ok { 0 } else { 1 });
            }
            // The apps Add apps would show, one `name<TAB>path` line each, then the end.
            "--list-apps" => {
                for a in installed::scan() {
                    println!("{}\t{}", a.name, a.path);
                }
                return Ok(());
            }
            // The name a blocked-app card would give this program (a check for support).
            "--app-name" => {
                let path = args.next().unwrap_or_default();
                println!("{}", icons::program_name(&path).unwrap_or_default());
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
        return shots::run(&dir);
    }
    if background {
        return background::run(fake);
    }
    run_window(fake, focus_again)
}

/// The backend of a window or of the background process. The window opens even when the
/// service is down (R37): the lazy pipe retries with every 2 s poll and the banner says so.
fn make_backend(fake: bool) -> Box<dyn Backend> {
    if fake {
        Box::new(FakeBackend::default())
    } else {
        Box::new(PipeBackend::new())
    }
}

fn run_window(fake: bool, focus_again: bool) -> Result<(), Box<dyn std::error::Error>> {
    let state = if fake {
        demo::demo_state()
    } else {
        State::default()
    };
    let mut vm = AppVM::new(make_backend(fake), state);
    vm.os_notices = notices::claim_os_notices();
    if fake {
        vm.installed = Some(demo::demo_apps());
    }
    let ui = LockdownUI::new()?;
    // The first picture comes from the view-model as it opens, before any pipe call, so the
    // window shows Connecting at once.
    let mut icons = IconCache::default();
    present(
        &ui,
        snapshot::build(&vm, &mut icons, 0),
        Instant::now(),
        Vec::new(),
    );

    let (tx, rx) = mpsc::channel::<Job>();
    let poll_queued = Arc::new(AtomicBool::new(false));
    {
        let weak = ui.as_weak();
        let poll_queued = poll_queued.clone();
        std::thread::Builder::new()
            .name("lockdown-worker".into())
            .spawn(move || worker(vm, icons, rx, poll_queued, weak))?;
    }
    let hub = Hub::Thread {
        tx: tx.clone(),
        poll_queued,
    };
    wire(&ui, &hub);
    // The first read: the window opens on Status while a block runs, else on New block.
    hub.run(move |vm| {
        vm.refresh();
        vm.follow_last_block();
        let running = vm
            .status
            .as_ref()
            .is_some_and(|st| !st.enforcing_ids.is_empty() || !st.in_break_ids.is_empty());
        vm.open_tab(if running { 6 } else { 4 });
        vm.running_apps = installed::running_now();
        if focus_again {
            vm.focus_again();
        }
    });
    // The installed apps for the Add apps picker: found once, off the window's thread.
    if !fake {
        std::thread::spawn(move || {
            let _ = tx.send(Job::Installed(installed::scan()));
        });
    }
    // The 2 s poll (R14, R37): a new status becomes notices and a fresh Status page. At most
    // one poll waits, so a slow pipe never stacks them.
    let poll_timer = slint::Timer::default();
    {
        let hub = hub.clone();
        poll_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_secs(2),
            move || hub.poll(),
        );
    }
    // The countdown of Status moves each second between two polls.
    let tick_timer = slint::Timer::default();
    {
        let weak = ui.as_weak();
        tick_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_secs(1),
            move || {
                if let Some(ui) = weak.upgrade() {
                    tick(&ui);
                }
            },
        );
    }
    ui.run()?;
    Ok(())
}

// ---- the worker ----

/// A change of the window that waits for the worker's answer, such as clearing a field
/// after an add that worked.
type UiFix = Box<dyn FnOnce(&LockdownUI) + Send>;
type Act = Box<dyn FnOnce(&mut AppVM) -> Option<UiFix> + Send>;

enum Job {
    /// One action of the window, with its number.
    Act(u64, Act),
    Poll,
    Installed(Vec<installed::FoundApp>),
}

/// Where the actions of the window run.
#[derive(Clone)]
enum Hub {
    /// The window: the worker thread.
    Thread {
        tx: mpsc::Sender<Job>,
        poll_queued: Arc<AtomicBool>,
    },
    /// The screenshots: the view-model on the window's thread, each action shown at once.
    Local(Rc<RefCell<(AppVM, IconCache)>>, slint::Weak<LockdownUI>),
}

impl Hub {
    /// Send one action. Its number goes up, so an older snapshot never paints over it.
    fn act(&self, f: impl FnOnce(&mut AppVM) -> Option<UiFix> + Send + 'static) {
        let seq = SENT.with(|s| {
            let n = s.get() + 1;
            s.set(n);
            n
        });
        match self {
            Hub::Thread { tx, .. } => {
                let _ = tx.send(Job::Act(seq, Box::new(f)));
            }
            Hub::Local(cell, weak) => {
                let Some(ui) = weak.upgrade() else { return };
                let (snap, fix) = {
                    let mut g = cell.borrow_mut();
                    let (vm, icons) = &mut *g;
                    let fix = f(vm);
                    (snapshot::build(vm, icons, seq), fix)
                };
                present(&ui, snap, Instant::now(), fix.into_iter().collect());
            }
        }
    }

    /// Send one action that needs no change of the window after it.
    fn run(&self, f: impl FnOnce(&mut AppVM) + Send + 'static) {
        self.act(move |vm| {
            f(vm);
            None
        });
    }

    fn poll(&self) {
        match self {
            Hub::Thread { tx, poll_queued } => {
                if !poll_queued.swap(true, Ordering::SeqCst) {
                    let _ = tx.send(Job::Poll);
                }
            }
            Hub::Local(..) => self.run(|vm| vm.poll()),
        }
    }
}

/// The New block page names the open apps a block would close, so they are read again
/// with each poll while that page is open.
fn on_new_block(vm: &AppVM) -> bool {
    matches!(vm.tab, Tab::Duration | Tab::Breaks | Tab::Start) || vm.confirm_needed()
}

/// The worker thread: it owns the view-model, runs every job in order, and after each batch
/// posts one snapshot to the window.
fn worker(
    mut vm: AppVM,
    mut icons: IconCache,
    rx: mpsc::Receiver<Job>,
    poll_queued: Arc<AtomicBool>,
    weak: slint::Weak<LockdownUI>,
) {
    let mut seq = 0;
    while let Ok(first) = rx.recv() {
        let mut jobs = vec![first];
        jobs.extend(rx.try_iter());
        let mut fixes: Vec<UiFix> = Vec::new();
        for job in jobs {
            match job {
                Job::Act(n, f) => {
                    fixes.extend(f(&mut vm));
                    seq = n;
                }
                Job::Poll => {
                    poll_queued.store(false, Ordering::SeqCst);
                    vm.poll();
                    if on_new_block(&vm) {
                        vm.running_apps = installed::running_now();
                    }
                }
                Job::Installed(apps) => vm.installed = Some(apps),
            }
        }
        let snap = snapshot::build(&vm, &mut icons, seq);
        let at = Instant::now();
        if weak
            .upgrade_in_event_loop(move |ui| present(&ui, snap, at, fixes))
            .is_err()
        {
            break;
        }
    }
}

// ---- the window's side ----

/// The snapshot the window shows, and when the worker took it.
struct Shown {
    snap: Snapshot,
    at: Instant,
}

thread_local! {
    // The number of the newest action the window sent.
    static SENT: Cell<u64> = const { Cell::new(0) };
    static SHOWN: RefCell<Option<Shown>> = const { RefCell::new(None) };
}

/// Show a snapshot, unless the window sent a newer action since: its own snapshot follows.
fn present(ui: &LockdownUI, snap: Snapshot, at: Instant, fixes: Vec<UiFix>) {
    for f in fixes {
        f(ui);
    }
    if snap.seq != SENT.with(Cell::get) {
        return;
    }
    SHOWN.with(|s| {
        let mut s = s.borrow_mut();
        snapshot::apply(ui, &snap, s.as_ref().map(|x| &x.snap));
        *s = Some(Shown { snap, at });
    });
}

/// Forget the shown snapshot, so the next one is written in full (the screenshots' scenes).
fn forget_shown() {
    SHOWN.with(|s| *s.borrow_mut() = None);
}

/// One second of the countdown of Status, from the time left at the last snapshot.
fn tick(ui: &LockdownUI) {
    SHOWN.with(|s| {
        let s = s.borrow();
        let Some(shown) = s.as_ref() else { return };
        let Some(left) = shown.snap.hero.left_ms else {
            return;
        };
        let left = (left - shown.at.elapsed().as_millis() as i64).max(0);
        let row = snapshot::hero_row(&shown.snap.hero, Some(left));
        let g = ui.global::<AppState>();
        if g.get_hero().countdown != row.countdown {
            g.set_hero(row);
        }
    });
}

/// The action of a block from the Settings box: minimize, or close (R12).
fn action_from(i: i32) -> BlockAction {
    if i >= 1 {
        BlockAction::Close
    } else {
        BlockAction::Minimize
    }
}

fn index(i: i32) -> usize {
    i.clamp(0, 100_000) as usize
}

/// The callbacks: one click becomes one job of the view-model (R34, R42). The native file
/// dialogs open on the window's thread; only their answer goes to the worker.
fn wire(ui: &LockdownUI, hub: &Hub) {
    let g = ui.global::<AppState>();
    macro_rules! on {
        ($cb:ident, |$vm:ident| $body:expr) => {{
            let h = hub.clone();
            g.$cb(move || h.run(move |$vm| $body));
        }};
        ($cb:ident, |$vm:ident, $a:ident| $body:expr) => {{
            let h = hub.clone();
            g.$cb(move |$a| h.run(move |$vm| $body));
        }};
        ($cb:ident, |$vm:ident, $a:ident, $b:ident| $body:expr) => {{
            let h = hub.clone();
            g.$cb(move |$a, $b| h.run(move |$vm| $body));
        }};
        ($cb:ident, |$vm:ident, $a:ident, $b:ident, $c:ident| $body:expr) => {{
            let h = hub.clone();
            g.$cb(move |$a, $b, $c| h.run(move |$vm| $body));
        }};
    }

    // The sidebar (R42, R50) and the message bar.
    on!(on_tab_picked, |vm, i| vm.open_tab(i));
    on!(on_dismiss_message, |vm| vm.dismiss_message());

    // Settings: the switches ride one UpdateSettings at each change (R10 to R14); the
    // service judges the loosening (R22).
    {
        let h = hub.clone();
        let weak = ui.as_weak();
        g.on_save_settings(move || {
            let Some(ui) = weak.upgrade() else { return };
            let g = ui.global::<AppState>();
            let (use_24h, task_manager, settings_app, protection, action) = (
                g.get_use_24h(),
                g.get_block_task_manager(),
                g.get_block_settings(),
                g.get_protection_on(),
                action_from(g.get_action_index()),
            );
            let notify = [
                g.get_notify_block_start(),
                g.get_notify_break_start(),
                g.get_notify_break_end(),
                g.get_notify_block_end(),
                g.get_notify_app_blocked(),
            ];
            h.run(move |vm| {
                let mut s = vm.state.settings.clone();
                s.use_24h = use_24h;
                s.block_task_manager = task_manager;
                s.block_settings = settings_app;
                s.protection_on = protection;
                s.action = action;
                s.notify_block_start = notify[0];
                s.notify_break_start = notify[1];
                s.notify_break_end = notify[2];
                s.notify_block_end = notify[3];
                s.notify_app_blocked = notify[4];
                vm.save_settings(s);
            });
        });
    }
    // Chrome (R28): one AllowChrome add, one removal per click.
    {
        let h = hub.clone();
        let weak = ui.as_weak();
        g.on_add_chrome(move |p| {
            if let Some(ui) = weak.upgrade() {
                ui.global::<AppState>().set_chrome_path("".into());
            }
            h.run(move |vm| vm.add_chrome(p.as_str()));
        });
    }
    {
        let h = hub.clone();
        g.on_browse_chrome(move || {
            if let Some(p) = dialogs::pick_app("Pick the chrome.exe to allow") {
                h.run(move |vm| vm.add_chrome(&p));
            }
        });
    }
    on!(on_remove_chrome, |vm, i| vm.remove_chrome(index(i)));

    // Lists (R3 to R6, R15): the service judges every edit (R20, R22).
    on!(on_list_picked, |vm, i| vm.pick_list(i));
    on!(on_do_new_list, |vm, n, k| {
        vm.set_new_list_kind(k);
        vm.new_list(&n);
    });
    on!(on_rename_list, |vm, n| vm.rename_list(&n));
    on!(on_delete_list, |vm| vm.delete_list());
    on!(on_remove_app, |vm, i| vm.remove_app(index(i)));
    on!(on_browse_app, |vm| vm.open_picker());
    {
        let h = hub.clone();
        g.on_add_by_name(move |n| {
            h.act(move |vm| {
                vm.add_by_name(&n);
                // The field empties only when the app went on the list.
                vm.message.is_none().then(|| -> UiFix {
                    Box::new(|ui| ui.global::<AppState>().set_exe_path("".into()))
                })
            });
        });
    }
    on!(on_recent_picked, |vm, i| vm.set_recent_index(i));
    on!(on_add_recent_app, |vm| vm.add_recent_app());
    on!(on_do_import, |vm, p| vm.import_from(&p));
    on!(on_do_export, |vm, p| vm.export_to(&p));
    {
        let h = hub.clone();
        g.on_browse_import(move || {
            if let Some(p) = dialogs::pick_list_file() {
                h.run(move |vm| vm.import_from(&p));
            }
        });
    }
    {
        let h = hub.clone();
        let weak = ui.as_weak();
        g.on_browse_export(move || {
            let name = weak
                .upgrade()
                .map(|ui| ui.global::<AppState>().get_chosen_name().to_string())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "list".to_string());
            if let Some(p) = dialogs::save_list_file(&name) {
                h.run(move |vm| vm.export_to(&p));
            }
        });
    }

    // The Add apps picker.
    on!(on_picker_close, |vm| vm.close_picker());
    on!(on_picker_search, |vm, q| vm.set_picker_query(q.to_string()));
    on!(on_picker_toggle, |vm, i| vm.toggle_pick(index(i)));
    on!(on_picker_add, |vm| vm.add_picked());
    {
        // The way out for a program the picker did not find: the system's file dialog.
        let h = hub.clone();
        g.on_picker_browse(move || {
            if let Some(p) = dialogs::pick_app("Add an app to the list") {
                h.run(move |vm| {
                    vm.close_picker();
                    vm.add_exe_path(&p);
                });
            }
        });
    }

    // New block: a start waits for the confirm (R19, R21, R31).
    on!(on_start_picked, |vm, i| vm.set_start_list(i));
    on!(on_start_end_changed, |vm, i| vm.set_start_end_kind(i));
    on!(on_preset_picked, |vm, m| vm.set_preset(m));
    on!(on_start_lasts_h_changed, |vm, s| vm
        .set_start_lasts_h(s.to_string()));
    on!(on_start_lasts_m_changed, |vm, s| vm
        .set_start_lasts_m(s.to_string()));
    on!(on_end_chip_picked, |vm, i| vm.pick_end_chip(index(i)));
    on!(on_break_mode_changed, |vm, i| vm.set_break_mode(i));
    on!(on_work_min_changed, |vm, s| {
        let brk = vm.break_min.clone();
        vm.set_breaks(s.to_string(), brk);
    });
    on!(on_break_min_changed, |vm, s| {
        let work = vm.work_min.clone();
        vm.set_breaks(work, s.to_string());
    });
    on!(on_allowance_min_changed, |vm, s| vm
        .set_allowance_min(s.to_string()));
    on!(on_intention_changed, |vm, s| vm
        .set_intention(s.to_string()));
    on!(on_start_now, |vm| {
        vm.running_apps = installed::running_now();
        vm.start_now();
    });
    // Test mode rides the Lasts fields; start_test clamps the total into 5 to 10 minutes (R31).
    on!(on_start_test, |vm| {
        let minutes = vm.start_lasts_minutes().unwrap_or(25);
        vm.start_test(minutes);
    });
    on!(on_focus_again, |vm| {
        vm.running_apps = installed::running_now();
        vm.focus_again();
    });
    {
        let h = hub.clone();
        g.on_date_picked(move |t, y, m, d| h.run(move |vm| vm.pick_date(&t, y, m, d)));
        let h = hub.clone();
        g.on_time_picked(move |t, hr, m| h.run(move |vm| vm.pick_time(&t, hr, m)));
    }

    // Schedules (R16, R18, R46).
    on!(on_sched_end_changed, |vm, i| vm.set_sched_end_kind(i));
    on!(on_sched_break_mode_changed, |vm, i| vm
        .set_sched_break_mode(i));
    on!(on_sched_work_min_changed, |vm, s| {
        let brk = vm.sched_break_min.clone();
        vm.set_sched_breaks(s.to_string(), brk);
    });
    on!(on_sched_break_min_changed, |vm, s| {
        let work = vm.sched_work_min.clone();
        vm.set_sched_breaks(work, s.to_string());
    });
    on!(on_sched_allowance_min_changed, |vm, s| vm
        .set_sched_allowance_min(s.to_string()));
    on!(on_sched_lasts_h_changed, |vm, s| vm
        .set_sched_lasts_h(s.to_string()));
    on!(on_sched_lasts_m_changed, |vm, s| vm
        .set_sched_lasts_m(s.to_string()));
    on!(on_repeat_kind_changed, |vm, i| vm.set_repeat_kind(i));
    on!(on_day_toggled, |vm, i, on| vm.set_repeat_day(index(i), on));
    on!(on_schedule_list_picked, |vm, i| vm
        .set_schedule_list_index(i));
    {
        let h = hub.clone();
        let weak = ui.as_weak();
        g.on_do_new_schedule(move || {
            let Some(ui) = weak.upgrade() else { return };
            let list = ui.global::<AppState>().get_schedule_list_index();
            h.run(move |vm| {
                vm.set_schedule_list_index(list);
                vm.new_schedule();
            });
        });
    }

    // Status: the frozen apps (R32), the allowance, and the end of a test (R31).
    on!(on_restart_app, |vm, i| vm.restart_app(index(i)));
    on!(on_start_allowance, |vm, i| vm.start_allowance(index(i)));
    on!(on_stop_allowance, |vm, i| vm.stop_allowance(index(i)));
    on!(on_end_test, |vm, id| vm.end_test(id.to_string()));
    on!(on_tighten_block, |vm, id, start_now, minutes| vm
        .tighten_block(id.to_string(), start_now, minutes));
    // Health: the end-to-end check (selfcheck).
    on!(on_run_check, |vm| vm.run_check());

    // The confirm (R19): Yes sends the waiting save, Cancel none.
    on!(on_confirm, |vm| {
        vm.confirm();
        vm.poll();
    });
    on!(on_cancel, |vm| vm.cancel());
}
