//! The Windows service host (R33) and the engine loop shared with console mode.
//!
//! `lockdownd service` is what the SCM runs: it reports StartPending, builds the engine,
//! then reports Running and refreshes the accepted controls on every tick — no
//! `SERVICE_ACCEPT_STOP` while the machine is locked (R22), so a Stop control is refused
//! while locked and honored when not. A system shutdown exits cleanly. `lockdownd console`
//! runs the same loop in the foreground without the SCM.
//!
//! Threads, as on Linux: the tick every 500 ms, the trusted-time refresh when the engine
//! asks for it (the refresh runs outside the engine lock so the tick keeps enforcing), the
//! UI pipe, and the UI watchdog every 10 s (R36).

use std::error::Error;
use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use lockdown_core::ipc::{self, Request, Response};
use lockdown_core::lock::{self, Change};

use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, FALSE, HANDLE,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
};

use super::super::api::Platform;
use super::install::set_dir_acl;
use super::procs::WinPlatform;
use crate::engine::{Engine, Event};
use crate::server;
use crate::store::Store;
use crate::timesrc;

define_windows_service!(ffi_service_main, service_main);

/// The service account name the SCM knows (R33). Dev-escape builds install a parallel
/// `LockdownTest` service so tests never touch a real `Lockdown` (R47).
#[cfg(feature = "dev-escape")]
pub const SERVICE_NAME: &str = "LockdownTest";
#[cfg(not(feature = "dev-escape"))]
pub const SERVICE_NAME: &str = "Lockdown";

/// One engine step (R33).
const TICK_MS: u64 = 500;
/// The UI watchdog period (R36).
const WATCHDOG_MS: u64 = 10_000;
/// How often the time thread asks the engine whether a refresh is due.
const TIME_POLL_MS: u64 = 500;
/// After a refresh attempt, wait this long before the next one (an offline machine must
/// not hammer the network).
const TIME_RETRY_MS: u64 = 5_000;
/// The wait hint reported while running.
const RUN_WAIT_HINT: Duration = Duration::from_secs(5);
/// The UI binary the watchdog keeps alive (R36).
const UI_EXE: &str = crate::engine::UI_EXE_WINDOWS;
/// RT7W-02: the wait between two tries to take the UI pipe name back.
const PIPE_RETRY_MS: u64 = 2_000;
/// RT7W-02: a pipe failure line runs at most once per minute (a squatter may sit for hours).
const PIPE_LOG_EVERY: Duration = Duration::from_secs(60);

/// The engine under one lock: the tick, the pipe handler, the watchdog and the SCM's stop
/// check all share it.
type EngineRef = Arc<Mutex<Engine<WinPlatform>>>;

/// `%ProgramData%\Lockdown`, dev-escape: `%ProgramData%\LockdownTest` (R35).
pub fn data_dir() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    Path::new(&base).join(SERVICE_NAME)
}

/// The per-boot token file the UI reads to connect (R35).
pub fn token_path() -> PathBuf {
    data_dir().join("token")
}

/// The folder of the running exe: `lockdownd.exe` and `lockdown.exe` live here (R36).
pub fn install_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find the running exe: {e}"))?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "the exe has no parent folder".to_string())
}

/// `lockdownd service`: hand over to the SCM; returns when the service has stopped (R33).
pub fn run_service() -> i32 {
    log_to_file();
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("lockdownd: cannot start the service dispatcher: {err}");
            1
        }
    }
}

/// Largest service log file; past it the file moves to `service.log.1` (service finding 7).
const LOG_MAX: u64 = 1 << 20;

/// The stderr pipe buffer: a stalled log thread can hold this much before a write waits.
const LOG_PIPE_BUFFER: u32 = 1 << 20;

/// A service has no console: send stderr (every `eprintln!` of the service, events included)
/// to `DATA_DIR\service.log`, so a failure can be read afterwards. Stderr goes into a pipe;
/// a log thread reads it line by line and writes each line with an IST time stamp, and the
/// file moves to `service.log.1` when it would pass [`LOG_MAX`] (service finding 7, 22 Nov
/// 2026: before, the file only started over at a service start and grew for as long as the
/// service ran). Any failure here leaves stderr as it is: logging never stops the service.
fn log_to_file() {
    use std::io::BufRead;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::System::Pipes::CreatePipe;

    let dir = data_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let mut read: HANDLE = null_mut();
    let mut write: HANDLE = null_mut();
    if unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), LOG_PIPE_BUFFER) } == 0 {
        return;
    }
    // SAFETY: `write` is the valid write end of the new pipe. It is never closed, so stderr
    // stays valid for the life of the process.
    let ok = unsafe {
        windows_sys::Win32::System::Console::SetStdHandle(
            windows_sys::Win32::System::Console::STD_ERROR_HANDLE,
            write,
        )
    };
    if ok == 0 {
        unsafe {
            CloseHandle(read);
            CloseHandle(write);
        }
        return;
    }
    // SAFETY: `read` is the valid read end of the pipe, owned by this File from here on.
    let reader = unsafe { std::fs::File::from_raw_handle(read as _) };
    let mut log = crate::svclog::RotatingLog::open(&dir.join("service.log"), LOG_MAX);
    thread::spawn(move || {
        // The read end must never close: a write to a pipe without a reader fails, and a
        // failed eprintln! panics. So the loop never ends and never drops the reader.
        let mut reader = std::mem::ManuallyDrop::new(io::BufReader::new(reader));
        let mut line: Vec<u8> = Vec::new();
        loop {
            line.clear();
            let got = reader.read_until(b'\n', &mut line);
            if matches!(got, Ok(n) if n > 0) {
                log.write_line(crate::svclog::pc_now(), &String::from_utf8_lossy(&line));
            } else {
                thread::sleep(Duration::from_millis(500));
            }
        }
    });
    eprintln!("[lockdownd] service start, pid {}", std::process::id());
}

/// `lockdownd console`: the same engine loop in the foreground, no SCM (R33).
pub fn run_console() -> i32 {
    eprintln!("[lockdownd] console mode; stop with Ctrl+C");
    let (engine, install) = match build_engine() {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("lockdownd: {err}");
            return 1;
        }
    };
    let token = super::pipe::new_token();
    if let Err(err) = super::pipe::write_token(&token_path(), &token) {
        eprintln!("lockdownd: cannot write the token: {err}");
        return 1;
    }
    let stop = Arc::new(AtomicBool::new(false));
    spawn_workers(engine, stop, None, install, token);
    // Runs until the process is killed; park for good.
    loop {
        thread::park();
    }
}

/// The SCM entry point: the dispatcher calls this on its own thread (R33).
fn service_main(_arguments: Vec<OsString>) {
    // RT6W-01: a user can set an empty DACL on their own running process, so the kill
    // rule's plain OpenProcess(PROCESS_TERMINATE) fails for it. SeDebugPrivilege on the
    // service's own token reaches every process the job allows. A failure is logged;
    // the service still starts and enforces what it can.
    if let Err(err) = super::install::enable_privilege("SeDebugPrivilege") {
        eprintln!("[lockdownd] cannot enable SeDebugPrivilege on the service token: {err}");
    }
    if let Err(err) = run_as_service() {
        eprintln!("lockdownd service: {err}");
        // No Stopped report: the SCM records the failure and the failure actions restart
        // the service after 1 s (FailureActionsOnNonCrashFailures, R36).
        std::process::exit(1);
    }
}

fn run_as_service() -> Result<(), Box<dyn Error>> {
    let stop = Arc::new(AtomicBool::new(false));
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let engine_slot: Arc<OnceLock<EngineRef>> = Arc::new(OnceLock::new());

    // The control handler must be registered before anything slow happens.
    let status_handle = {
        let stop = Arc::clone(&stop);
        let stop_tx = stop_tx.clone();
        let slot = Arc::clone(&engine_slot);
        service_control_handler::register(SERVICE_NAME, move |control| match control {
            ServiceControl::Stop => {
                if slot_locked(&slot) {
                    // Refuse while locked (R22): the service keeps running.
                    ServiceControlHandlerResult::Other(ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
                } else {
                    eprintln!("[lockdownd] SCM stop accepted (not locked)");
                    stop.store(true, Ordering::SeqCst);
                    let _ = stop_tx.send(());
                    ServiceControlHandlerResult::NoError
                }
            }
            ServiceControl::Shutdown => {
                // A system shutdown exits cleanly (R33).
                stop.store(true, Ordering::SeqCst);
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?
    };
    report(
        &status_handle,
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        Duration::from_secs(10),
    )?;

    let (engine, install) = build_engine()?;
    let _ = engine_slot.set(Arc::clone(&engine));

    let token = super::pipe::new_token();
    super::pipe::write_token(&token_path(), &token)
        .map_err(|e| format!("cannot write the token: {e}"))?;

    // Report Running with the controls the current lock state allows; the tick thread
    // refreshes the accepted controls from every tick on (R22).
    let controls = if engine_locked(&engine) {
        ServiceControlAccept::SHUTDOWN
    } else {
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
    };
    report(
        &status_handle,
        ServiceState::Running,
        controls,
        RUN_WAIT_HINT,
    )?;

    let left = spawn_workers(
        Arc::clone(&engine),
        Arc::clone(&stop),
        Some(status_handle),
        install,
        token,
    );

    // Wait for the stop or shutdown signal from the control handler, or the flag set on
    // the pipe path (a Quit or an allowed Uninstall through the UI pipe, R22).
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match stop_rx.recv_timeout(Duration::from_millis(200)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    eprintln!("[lockdownd] stopping");
    report(
        &status_handle,
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        Duration::from_secs(30),
    )?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while left.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    // Keep the awake time since the last periodic save (R26, R27 addendum). A worker that
    // still holds the engine past the deadline must not hold up the stop.
    if let Ok(mut guard) = engine.try_lock() {
        guard.save_time_on_stop();
    }
    report(
        &status_handle,
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        Duration::ZERO,
    )?;
    Ok(())
}

/// Build the engine: the data directory with its ACL (R35), the store, the platform.
fn build_engine() -> Result<(EngineRef, PathBuf), String> {
    let install = install_dir()?;
    let dir = data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    set_dir_acl(&dir).map_err(|e| format!("cannot set the ACL of {}: {e}", dir.display()))?;
    let (store, load) = Store::open_with(&dir, &super::install::set_key_acl)
        .map_err(|e| format!("cannot open the store in {}: {e}", dir.display()))?;
    // The long form, so the caller check of window reports (R45 addendum) compares like
    // with like: the client's path is read in the long form too.
    let install_long = super::procs::long_path(&install.to_string_lossy());
    let mut engine = Engine::new(WinPlatform::new(), store, load, &install_long);
    // Session 0 sees none of the user's windows: take them from the desktop part's reports.
    engine.use_window_reports();
    // R41, R47 (lead review): a dev-escape build only ever acts inside the fixture folder. The
    // SCM gives a service no test environment, so the scope is set here, never from env.
    #[cfg(feature = "dev-escape")]
    engine.set_scope(Some(crate::engine::DEV_SCOPE_WIN.to_string()));
    Ok((Arc::new(Mutex::new(engine)), install))
}

/// Start the four worker threads; the returned counter drops to zero when all are done.
fn spawn_workers(
    engine: EngineRef,
    stop: Arc<AtomicBool>,
    status: Option<ServiceStatusHandle>,
    install: PathBuf,
    token: String,
) -> Arc<AtomicUsize> {
    let left = Arc::new(AtomicUsize::new(4));
    spawn_worker(Arc::clone(&left), {
        let engine = Arc::clone(&engine);
        let stop = Arc::clone(&stop);
        move || {
            let reporter = status.map(|handle| {
                Box::new(move |controls: ServiceControlAccept| {
                    report(&handle, ServiceState::Running, controls, RUN_WAIT_HINT)
                        .map_err(|e| e.to_string())
                }) as Reporter
            });
            tick_loop(engine, stop, reporter)
        }
    });
    spawn_worker(Arc::clone(&left), {
        let engine = Arc::clone(&engine);
        let stop = Arc::clone(&stop);
        move || time_loop(engine, stop)
    });
    spawn_worker(Arc::clone(&left), {
        let engine = Arc::clone(&engine);
        let stop = Arc::clone(&stop);
        move || pipe_loop(engine, stop, token, ipc::WINDOWS_PIPE)
    });
    drop(engine);
    spawn_worker(Arc::clone(&left), move || watchdog_loop(stop, install));
    left
}

/// One worker thread; the counter also drops when the body panics, so a stop never waits
/// for a dead worker.
fn spawn_worker(left: Arc<AtomicUsize>, body: impl FnOnce() + Send + 'static) {
    thread::spawn(move || {
        let _done = WorkerDone(left);
        body();
    });
}

struct WorkerDone(Arc<AtomicUsize>);

impl Drop for WorkerDone {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One Running report to the SCM with the controls the tick allows (R22).
type Reporter = Box<dyn FnMut(ServiceControlAccept) -> Result<(), String> + Send>;

/// A failed SCM report is logged at most once per this span.
const REPORT_LOG_EVERY: Duration = Duration::from_secs(60);

/// The tick loop (R33): one engine step every 500 ms, log the events, and refresh the
/// accepted controls each tick — never Stop in a release build (owner, 25 Nov 2026). Service
/// finding 5 (22 Nov 2026): a failed status report never ends the loop. The SCM can refuse
/// one report (a busy or locked service database); the loop logs it, keeps enforcing, and
/// reports again on the next tick. Only `stop` ends the loop.
fn tick_loop(engine: EngineRef, stop: Arc<AtomicBool>, reporter: Option<Reporter>) {
    let mut own_exe = ExeWatch::new();
    // Fix 7: the snapshot runs on this thread's own platform with the engine lock free, so
    // a pipe request never waits for a snapshot (the window froze while it did).
    let mut snapper = WinPlatform::new();
    let step = move || {
        if own_exe.replaced() {
            // An update put a new lockdownd.exe in place (the installer renamed this one).
            // Exit without reporting Stopped: the SCM failure actions start the new file
            // within 1 s, and the saved state re-arms every block (R27, R36).
            eprintln!("[lockdownd] a new lockdownd.exe is installed; restarting into it");
            std::process::exit(3);
        }
        let events = crate::engine::tick_unlocked(&engine, &mut snapper);
        let controls = {
            let guard = lock_engine(&engine);
            let boot = guard.platform.boot_id();
            // Owner rule (25 Nov 2026): a release build never accepts Stop, with or without
            // a block. A dev-escape test build accepts it when nothing is locked.
            if lock::quit_or_uninstall(&guard.state, guard.trusted_now(), &boot).is_err() {
                ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            }
        };
        for event in &events {
            log_event(event);
        }
        controls
    };
    run_ticks(&stop, reporter, step);
}

/// The loop of [`tick_loop`]: run `step` (one engine tick; it answers the controls to
/// accept), report Running with them, rest, until `stop`. A failed report is logged at
/// most once per [`REPORT_LOG_EVERY`] and retried on the next tick; it never ends the loop
/// (service finding 5).
fn run_ticks(
    stop: &AtomicBool,
    mut reporter: Option<Reporter>,
    mut step: impl FnMut() -> ServiceControlAccept,
) {
    let mut report_failures: u32 = 0;
    let mut report_logged: Option<Instant> = None;
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let controls = step();
        if let Some(report_running) = reporter.as_mut() {
            match report_running(controls) {
                Ok(()) => {
                    if report_failures > 0 {
                        eprintln!(
                            "[lockdownd] the SCM status report works again after {report_failures} failed ticks"
                        );
                    }
                    report_failures = 0;
                    report_logged = None;
                }
                Err(err) => {
                    if report_logged.is_none_or(|t| t.elapsed() >= REPORT_LOG_EVERY) {
                        eprintln!(
                            "[lockdownd] the SCM status report failed (still enforcing, retrying each tick): {err}"
                        );
                    }
                    report_logged = Some(Instant::now());
                    report_failures = report_failures.saturating_add(1);
                }
            }
        }
        rest(stop, TICK_MS);
    }
}

/// Watches the service's own exe path for an update (size or write time changed, or a new
/// file at the path). Checked every 10 s; a path that cannot be read counts as unchanged, so
/// a read error never restarts the service.
struct ExeWatch {
    path: Option<PathBuf>,
    stamp: Option<(u64, std::time::SystemTime)>,
    next: Instant,
}

impl ExeWatch {
    fn new() -> Self {
        let path = std::env::current_exe().ok();
        let stamp = path.as_deref().and_then(Self::stamp_of);
        Self {
            path,
            stamp,
            next: Instant::now() + Duration::from_secs(10),
        }
    }

    fn stamp_of(path: &Path) -> Option<(u64, std::time::SystemTime)> {
        let meta = std::fs::metadata(path).ok()?;
        Some((meta.len(), meta.modified().ok()?))
    }

    fn replaced(&mut self) -> bool {
        if Instant::now() < self.next {
            return false;
        }
        self.next = Instant::now() + Duration::from_secs(10);
        let (Some(path), Some(old)) = (self.path.as_deref(), self.stamp) else {
            return false;
        };
        matches!(Self::stamp_of(path), Some(now) if now != old)
    }
}

/// The trusted-time loop: refresh when the engine asks, outside the engine lock (R33).
fn time_loop(engine: EngineRef, stop: Arc<AtomicBool>) {
    // The anchor's monotonic clock must be the engine's own scale (GetTickCount64, R24);
    // never the PC clock.
    let mono = || unsafe { GetTickCount64() } as i64;
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let due = lock_engine(&engine).needs_time();
        if !due {
            rest(&stop, TIME_POLL_MS);
            continue;
        }
        let boot = lock_engine(&engine).platform.boot_id();
        if let Some(anchor) = timesrc::refresh(&mono, &boot) {
            lock_engine(&engine).set_anchor(anchor);
        }
        // A failed refresh would otherwise spin; wait before asking again.
        rest(&stop, TIME_RETRY_MS);
    }
}

/// The UI pipe loop (R34): one shared engine behind the handler. RT7W-02: a failed serve
/// (a user process holding the pipe name keeps the first instance away from the service)
/// does not end the loop for the rest of the boot any more: the loop logs, waits 2 s, and
/// serves again until `stop`, so the UI gets its pipe back as soon as the squatter leaves.
/// A failure is logged at most once a minute.
fn pipe_loop(engine: EngineRef, stop: Arc<AtomicBool>, token: String, pipe_name: &str) {
    let handler_stop = Arc::clone(&stop);
    let handler: super::pipe::Handler = Arc::new(move |request, caller| {
        // The engine is locked only around the state work: a Change that hashes files does
        // it without the lock (R34 addendum).
        let response = server::handle_shared_from(|| lock_engine(&engine), request.clone(), caller);
        // A quit or an allowed uninstall stops the service through this same pipe (R22):
        // the service refuses an SCM stop while locked, and the pipe asks the same question
        // first. The service stops itself cleanly through the normal shutdown path.
        let lets_go = matches!(
            request,
            Request::Change {
                change: Change::Quit | Change::Uninstall
            }
        );
        if lets_go && response == Response::Ok {
            eprintln!("[lockdownd] quit or uninstall allowed through the pipe; stopping");
            handler_stop.store(true, Ordering::SeqCst);
        }
        response
    });
    let mut last_log: Option<Instant> = None;
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        // A fresh token and handler per try: serve takes them by value (RT7W-02).
        match super::pipe::serve(
            pipe_name,
            token.clone(),
            Arc::clone(&handler),
            Arc::clone(&stop),
        ) {
            Ok(()) => return,
            Err(err) => {
                // The squatter may hold the name for hours; one line a minute is plenty.
                if last_log.is_none_or(|t| t.elapsed() >= PIPE_LOG_EVERY) {
                    eprintln!(
                        "[lockdownd] the UI pipe failed, retrying every {PIPE_RETRY_MS} ms: {err}"
                    );
                    last_log = Some(Instant::now());
                }
            }
        }
        rest(&stop, PIPE_RETRY_MS);
    }
}

/// The UI watchdog (R36): at once when the service starts, then every 10 s, start
/// `<install>\lockdown.exe --background` in the active console session when it is not
/// running there (R45 addendum, 22 Nov 2026: no first 10 s wait, so window reports start
/// soon after every boot, install and update). Never in session 0; skipped when no
/// user is logged on. It runs whether or not a block is on (21 Nov 2026): the background
/// process holds the tray icon, and an update that closes the old one gets the new one back.
fn watchdog_loop(stop: Arc<AtomicBool>, install: PathBuf) {
    let folder = install.to_string_lossy().into_owned();
    // Fix 7: the watchdog's snapshot runs on its own platform with the engine lock free, and
    // reads no command-line files (it only needs names, paths and sessions).
    let mut snapper = WinPlatform::new();
    snapper.set_arg_files(false, &[], false);
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        // Session 0 never gets a UI (R36); u32::MAX means no console session.
        if session != 0 && session != u32::MAX {
            let running = snapper.snapshot().iter().any(|p| {
                p.name.eq_ignore_ascii_case(UI_EXE)
                    && path_in_folder(&p.path, &folder)
                    && p.session == session
            });
            if !running {
                start_ui(&install, session);
            }
        }
        rest(&stop, WATCHDOG_MS);
    }
}

/// RT5W-04: true when `path` is inside `folder`: it starts with the folder plus a `\`,
/// compared case-insensitively with `/` treated as `\`. A bare prefix match would also
/// count a neighbour folder ('C:\Program Files\Lockdown-Evil\lockdown.exe' must not count
/// as the UI running from 'C:\Program Files\Lockdown').
fn path_in_folder(path: &str, folder: &str) -> bool {
    let key = path.replace('/', "\\").to_ascii_lowercase();
    let mut prefix = folder.replace('/', "\\").to_ascii_lowercase();
    while prefix.ends_with('\\') {
        prefix.pop();
    }
    if prefix.is_empty() {
        return false;
    }
    prefix.push('\\');
    key.starts_with(&prefix)
}

/// The environment block of a user token (CreateEnvironmentBlock), freed on drop. Service
/// finding 9 (22 Nov 2026): without it the UI started by the watchdog inherited the
/// service's SYSTEM environment (APPDATA, USERPROFILE and TEMP of the system profile).
struct UserEnvironment(*mut std::ffi::c_void);

impl UserEnvironment {
    /// The user's own environment, without the service's variables (bInherit = FALSE).
    fn of(token: HANDLE) -> io::Result<UserEnvironment> {
        let mut block: *mut std::ffi::c_void = null_mut();
        if unsafe { CreateEnvironmentBlock(&mut block, token, FALSE) } == 0 || block.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(UserEnvironment(block))
    }

    /// The block's `NAME=value` entries (UTF-16, each NUL-ended, a second NUL at the end).
    #[cfg(test)]
    fn entries(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = self.0 as *const u16;
        loop {
            let mut len = 0usize;
            // SAFETY: the block is a list of NUL-ended strings ended by an empty string.
            while unsafe { *at.add(len) } != 0 {
                len += 1;
            }
            if len == 0 {
                return out;
            }
            let units = unsafe { std::slice::from_raw_parts(at, len) };
            out.push(String::from_utf16_lossy(units));
            at = unsafe { at.add(len + 1) };
        }
    }
}

impl Drop for UserEnvironment {
    fn drop(&mut self) {
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

/// Start the UI in `session` as the logged-on user (R36), with the user's own environment
/// (service finding 9). Every failure is logged, never fatal: the watchdog tries again in
/// 10 s. When the user's environment cannot be built, the UI still starts, with the
/// service's environment as before, and the failure is logged.
fn start_ui(install: &Path, session: u32) {
    let exe = install.join(UI_EXE);
    if !exe.exists() {
        return; // no UI installed next to this exe (a service-only machine)
    }
    let mut token: HANDLE = null_mut();
    if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
        return; // no user is logged on in that session (R36)
    }
    let _keep = HandleGuard(token);
    let env = match UserEnvironment::of(token) {
        Ok(env) => Some(env),
        Err(err) => {
            eprintln!("[lockdownd] cannot build the user environment for session {session}: {err}");
            None
        }
    };
    let (env_ptr, env_flags) = match &env {
        Some(env) => (env.0 as *const std::ffi::c_void, CREATE_UNICODE_ENVIRONMENT),
        None => (std::ptr::null(), 0),
    };
    let app: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let mut params: Vec<u16> = format!("\"{}\" --background", exe.display())
        .encode_utf16()
        .chain([0])
        .collect();
    let mut desktop: Vec<u16> = "winsta0\\default".encode_utf16().chain([0]).collect();
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: desktop.as_mut_ptr(),
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    let ok = unsafe {
        CreateProcessAsUserW(
            token,
            app.as_ptr(),
            params.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            FALSE,
            env_flags,
            env_ptr,
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok != 0 {
        unsafe {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    } else {
        eprintln!(
            "[lockdownd] could not start {} in session {session}: {}",
            exe.display(),
            io::Error::last_os_error()
        );
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// The lock answer for the SCM's stop decision (R22). Before the engine exists the service
/// is still starting and no stop is advertised; refuse to be safe.
fn slot_locked(slot: &OnceLock<EngineRef>) -> bool {
    match slot.get() {
        Some(engine) => engine_locked(engine),
        None => true,
    }
}

/// True when a Stop must be refused: always in a release build (owner, 25 Nov 2026); in a
/// dev-escape test build only while locked (R22).
fn engine_locked(engine: &EngineRef) -> bool {
    let guard = lock_engine(engine);
    let boot = guard.platform.boot_id();
    lock::quit_or_uninstall(&guard.state, guard.trusted_now(), &boot).is_err()
}

/// Lock the engine, keeping the service alive when a worker panicked mid-update.
fn lock_engine(engine: &EngineRef) -> MutexGuard<'_, Engine<WinPlatform>> {
    engine.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One status report to the SCM.
fn report(
    handle: &ServiceStatusHandle,
    state: ServiceState,
    controls: ServiceControlAccept,
    wait_hint: Duration,
) -> Result<(), Box<dyn Error>> {
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: controls,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint,
        process_id: None,
    })?;
    Ok(())
}

/// One event line (R14). A session-0 service cannot show a window; the UI learns about
/// block and break changes through the pipe, the service only logs (task note).
fn log_event(event: &Event) {
    eprintln!("[lockdownd] {event:?}");
}

/// Sleep `ms` in short slices so a stop is seen quickly.
fn rest(stop: &AtomicBool, ms: u64) {
    let mut left = ms;
    while left > 0 {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let slice = left.min(50);
        thread::sleep(Duration::from_millis(slice));
        left -= slice;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::testutil::*;

    #[test]
    fn rt5w04_path_in_folder_boundary() {
        let folder = r"C:\Program Files\Lockdown";
        let other = r"C:\Program Files\LockdownOther";
        // The UI exe counts when it is inside the folder, in any letter case; a forward
        // slash is the same separator.
        assert!(path_in_folder(
            r"C:\Program Files\Lockdown\lockdown.exe",
            folder
        ));
        assert!(path_in_folder(
            r"c:/program files/LOCKDOWN/lockdown.exe",
            folder
        ));
        // A path that only starts with the folder text, with no separator after it,
        // never counts (RT5W-04).
        assert!(!path_in_folder(
            r"C:\Program Files\Lockdown-Evil\lockdown.exe",
            folder
        ));
        assert!(!path_in_folder(
            r"C:\Program Files\LockdownX\lockdown.exe",
            folder
        ));
        assert!(!path_in_folder(folder, folder));
        // Another folder keeps its own exe to itself.
        assert!(path_in_folder(
            r"C:\Program Files\LockdownOther\lockdown.exe",
            other
        ));
        assert!(!path_in_folder(
            r"C:\Program Files\Lockdown\lockdown.exe",
            other
        ));
    }

    /// Service finding 9 (22 Nov 2026): the environment the watchdog hands the UI is the
    /// token user's own: it holds that user's USERPROFILE and APPDATA. The test uses this
    /// process's token (the test user), the same call the watchdog makes for the console
    /// user's token.
    #[test]
    fn r36_ui_environment_is_the_users() {
        use windows_sys::Win32::Security::TOKEN_QUERY;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token: HANDLE = null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
            0,
            "the process token opens"
        );
        let _keep = HandleGuard(token);
        let env = UserEnvironment::of(token).expect("the user environment builds");
        let entries = env.entries();
        let profile = entries
            .iter()
            .find_map(|e| e.strip_prefix("USERPROFILE="))
            .expect("the block names USERPROFILE");
        assert!(
            !profile.to_ascii_lowercase().contains("systemprofile"),
            "the block holds a user profile, not SYSTEM's: {profile}"
        );
        assert!(
            entries.iter().any(|e| e.starts_with("APPDATA=")),
            "the block names APPDATA"
        );
    }

    /// Service finding 5 (22 Nov 2026): a failed SCM status report does not end the tick
    /// loop. The reporter fails its first 3 calls; the loop keeps ticking and reporting
    /// until `stop`. Before the fix the first failure ended the loop: one tick, one call.
    /// The step stands in for the engine tick, so a slow process snapshot on a busy test
    /// machine cannot change the result.
    #[test]
    fn r33_tick_loop_survives_a_failed_status_report() {
        let stop = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let ticks = Arc::new(AtomicUsize::new(0));
        let reporter: Reporter = {
            let calls = Arc::clone(&calls);
            Box::new(move |_controls: ServiceControlAccept| {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n < 3 {
                    Err("the SCM database is locked".to_string())
                } else {
                    Ok(())
                }
            })
        };
        let done = {
            let stop = Arc::clone(&stop);
            let ticks = Arc::clone(&ticks);
            thread::spawn(move || {
                run_ticks(&stop, Some(reporter), || {
                    ticks.fetch_add(1, Ordering::SeqCst);
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                })
            })
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        while calls.load(Ordering::SeqCst) < 6 {
            assert!(
                !done.is_finished(),
                "the tick loop ended after {} reports",
                calls.load(Ordering::SeqCst)
            );
            assert!(Instant::now() < deadline, "the tick loop stopped reporting");
            thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::SeqCst);
        done.join().expect("the tick loop ends on stop");
        assert!(
            ticks.load(Ordering::SeqCst) >= 6,
            "every report follows a tick"
        );
    }

    /// RT7W-02: a user process that holds the pipe name must not keep the UI's pipe down
    /// for the rest of the boot. The squatter takes the name first; the retry loop serves
    /// a Hello answer within 10 s of the squatter's leave, then stops.
    #[test]
    fn rt7w02_pipe_loop_serves_after_the_squatter_leaves() {
        use std::io::{BufRead, BufReader, Write};

        use crate::platform::windows::pipe::new_token;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
        };
        use windows_sys::Win32::System::Pipes::{
            CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
        };

        // A unique test name, never the real ipc::WINDOWS_PIPE.
        let name = format!(r"\\.\pipe\lockdown-test-{}", &new_token()[..16]);
        let name_w: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // The squatter: a plain first pipe instance on the loop's name.
        let squatter = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                65536,
                65536,
                0,
                std::ptr::null(),
            )
        };
        assert!(
            !squatter.is_null() && squatter != INVALID_HANDLE_VALUE,
            "the squatter holds the pipe name"
        );

        // The loop under test serves a real engine in a temp folder.
        let tmp = tempfile::tempdir().expect("temp dir");
        let (store, load) = open_store(tmp.path());
        let engine: EngineRef = Arc::new(Mutex::new(Engine::new(
            WinPlatform::new(),
            store,
            load,
            INSTALL,
        )));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let stop = Arc::clone(&stop);
            let name = name.clone();
            thread::spawn(move || pipe_loop(engine, stop, "loop-token".to_string(), &name));
        }

        // The squatter lets go after about 1 s; the next try takes the name back. The
        // raw HANDLE is not Send, so the thread carries it as an integer.
        let squatter_id = squatter as isize;
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(1000));
            unsafe {
                CloseHandle(squatter_id as windows_sys::Win32::Foundation::HANDLE);
            };
        })
        .join()
        .expect("the squatter closes");

        // Before the fix the single serve failure ended the loop for good, so no client
        // ever connects: this is the assert that fails before the fix and passes after.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut file = loop {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&name)
            {
                Ok(file) => break file,
                Err(_) => {
                    assert!(
                        Instant::now() < deadline,
                        "the UI pipe never came back within 10 s of the squatter"
                    );
                    thread::sleep(Duration::from_millis(50));
                }
            }
        };
        let mut reader = BufReader::new(file.try_clone().expect("the pipe handle clones"));
        file.write_all(
            ipc::encode(&Request::Hello {
                protocol: ipc::PROTOCOL,
                token: "loop-token".to_string(),
            })
            .as_bytes(),
        )
        .expect("the hello is sent");
        let mut line = String::new();
        reader.read_line(&mut line).expect("the answer is read");
        assert_eq!(
            ipc::decode::<Response>(line.trim_end()).expect("the answer decodes"),
            Response::Ok,
            "a client got a Hello answer from the loop"
        );

        stop.store(true, Ordering::SeqCst);
    }
}
