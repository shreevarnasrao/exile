//! The Linux service runner (T21B): what `lockdownd` does with its argv (R36, R37, R39, R22, R47).
//!
//! `run` is what systemd starts: it creates the state and run dirs with their modes, opens the
//! store, builds the engine, writes the per-boot token, and shares the engine behind a mutex
//! between a 500 ms tick thread, a time thread, and the unix socket. SIGTERM and SIGINT exit 0;
//! while installed, systemd `Restart=always` starts the service again (R36, the watchdog).
//!
//! `status` prints the status JSON. `uninstall-check` is what the package's prerm calls (R22):
//! it asks the running service whether uninstall is allowed.
//!
//! The service never shows a window: a session-0 service cannot, so block and break notices are
//! only logged here. The UI shows them (R14).
//!
//! In a dev-escape build only, `LOCKDOWN_STATE_DIR` and `LOCKDOWN_RUN_DIR` move the two dirs so
//! tests never touch real paths, and `LOCKDOWN_DEV_ESCAPE` points the engine scope at the Linux
//! fixture folder (R47). A default build ignores these env vars and their names are compiled out.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use lockdown_core::ipc::{Request, Response};
use lockdown_core::lock::Change;

use crate::engine::{Engine, Event};
use crate::platform::api::Platform;
use crate::platform::linux::procs::LinuxPlatform;
use crate::platform::linux::socket;
use crate::server;
use crate::store::Store;
use crate::timesrc;

/// The signed state: key file plus the two state copies (R35). Mode 0700, root only (R39).
const STATE_DIR: &str = "/var/lib/lockdown";
/// Sockets and the token file living only for this boot (R34, R35). Mode 0755.
const RUN_DIR: &str = "/run/lockdown";
/// Where the package installs the enforcer (R39).
const INSTALL_DIR: &str = "/usr/lib/lockdown";
/// The socket file inside [`RUN_DIR`], the same path the core and the client share (R34).
const SOCKET_FILE: &str = "lockdown.sock";
/// The token file inside [`RUN_DIR`] (R35).
const TOKEN_FILE: &str = "token";
/// One engine step (R39).
const TICK_EVERY: Duration = Duration::from_millis(500);
/// How often the time thread looks whether a refresh is due (R23, R27).
const TIME_POLL: Duration = Duration::from_secs(5);
/// How often the main thread notices SIGTERM or SIGINT.
const STOP_POLL: Duration = Duration::from_millis(100);

// Exit codes: 0 ok, 1 an internal failure, 2 bad usage, 3 locked, 4 not reachable.

/// What the caller asked for on argv[1].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Start the enforcer (what systemd starts).
    Run,
    /// Print the status JSON.
    Status,
    /// Ask the running service whether uninstall is allowed now (R22).
    UninstallCheck,
}

/// argv[1..] -> one command. `None` is bad usage: no argument, an unknown one, or extra ones.
pub fn parse_args(args: &[String]) -> Option<Command> {
    match args {
        [one] if one == "run" => Some(Command::Run),
        [one] if one == "status" => Some(Command::Status),
        [one] if one == "uninstall-check" => Some(Command::UninstallCheck),
        _ => None,
    }
}

/// Bad usage (R39).
pub fn usage() -> i32 {
    eprintln!("usage: lockdownd run|status|uninstall-check");
    2
}

/// The daemon (R36, R37, R39). Returns only an exit code for the failures before any thread
/// starts; from then on the process ends through `exit` only.
pub fn run_daemon() -> i32 {
    let state_dir = state_dir();
    let run_dir = run_dir();
    if let Err(e) = make_dir(&state_dir, 0o700) {
        eprintln!("lockdownd: cannot create {}: {e}", state_dir.display());
        return 1;
    }
    if let Err(e) = make_dir(&run_dir, 0o755) {
        eprintln!("lockdownd: cannot create {}: {e}", run_dir.display());
        return 1;
    }
    let (store, load) = match Store::open(&state_dir) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!(
                "lockdownd: cannot open the store in {}: {e}",
                state_dir.display()
            );
            return 1;
        }
    };
    #[cfg(feature = "dev-escape")]
    let mut engine = Engine::new(LinuxPlatform::default(), store, load, INSTALL_DIR);
    #[cfg(not(feature = "dev-escape"))]
    let engine = Engine::new(LinuxPlatform::default(), store, load, INSTALL_DIR);
    // R41, R47 (lead review): a dev-escape build only ever acts inside the fixture folder,
    // whether or not the env var is set.
    #[cfg(feature = "dev-escape")]
    engine.set_scope(Some(crate::engine::DEV_SCOPE_LINUX.to_string()));
    let engine = Arc::new(Mutex::new(engine));

    let token = socket::new_token();
    if let Err(e) = socket::write_token(&run_dir.join(TOKEN_FILE), &token) {
        eprintln!("lockdownd: cannot write the token file: {e}");
        return 1;
    }
    let socket_path = run_dir.join(SOCKET_FILE);

    install_signal_stop();

    // Thread 1: the enforcer tick. Events go to stderr, which journald keeps (R14, R37).
    {
        let engine = Arc::clone(&engine);
        thread::Builder::new()
            .name("tick".into())
            .spawn(move || {
                let mut snapper = LinuxPlatform::default();
                loop {
                    thread::sleep(TICK_EVERY);
                    for event in tick_once(&engine, &mut snapper) {
                        eprintln!("lockdownd: {}", describe(&event));
                    }
                }
            })
            .expect("the tick thread starts");
    }

    // Thread 2: trusted time. The network refresh runs outside the lock; a query may wait
    // seconds, and the tick must not (R23, R27). The clock is its own LinuxPlatform because
    // CLOCK_BOOTTIME and boot_id carry no state.
    {
        let engine = Arc::clone(&engine);
        thread::Builder::new()
            .name("time".into())
            .spawn(move || {
                let clock = LinuxPlatform::default();
                loop {
                    thread::sleep(TIME_POLL);
                    if !lock_engine(&engine).needs_time() {
                        continue;
                    }
                    let boot_id = clock.boot_id();
                    let mono = || clock.mono_ms();
                    let anchor = timesrc::refresh(&mono, &boot_id);
                    if let Some(anchor) = anchor {
                        lock_engine(&engine).set_anchor(anchor);
                    }
                }
            })
            .expect("the time thread starts");
    }

    // Thread 3: the UI pipe. The handler answers one request (R34); it locks the engine only
    // around the state work, never while a Change hashes files (R34 addendum).
    {
        let engine = Arc::clone(&engine);
        let stop = Arc::new(AtomicBool::new(false));
        thread::Builder::new()
            .name("pipe".into())
            .spawn(move || {
                let handler: socket::Handler = Arc::new(move |request| {
                    server::handle_shared(|| lock_engine(&engine), request)
                });
                if let Err(e) =
                    socket::serve(&socket_path, token, handler, stop, socket::WRITE_TIMEOUT)
                {
                    eprintln!("lockdownd: the pipe server failed: {e}");
                    // Dead means systemd starts us again within a second (R36).
                    std::process::exit(1);
                }
            })
            .expect("the pipe thread starts");
    }

    // SIGTERM and SIGINT set the flag; exit 0 and let systemd restart us while installed (R36).
    while !signal_stop() {
        thread::sleep(STOP_POLL);
    }
    // Keep the awake time since the last periodic save (R26, R27 addendum).
    lock_engine(&engine).save_time_on_stop();
    0
}

/// `status`: print the status JSON of the running service. Exit 0, or 4 when it is unreachable.
pub fn status_cmd() -> i32 {
    let mut client = match connect() {
        Ok(client) => client,
        Err(e) => {
            eprintln!("lockdownd: the service is not reachable: {e}");
            return 4;
        }
    };
    match client.call(&Request::GetStatus) {
        Ok(Response::Status { status }) => match serde_json::to_string(&status) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err(e) => {
                eprintln!("lockdownd: {e}");
                4
            }
        },
        Ok(_) => {
            eprintln!("lockdownd: unexpected reply to status");
            4
        }
        Err(e) => {
            eprintln!("lockdownd: {e}");
            4
        }
    }
}

/// `uninstall-check` (R22): what prerm calls. Exit 0 when uninstall is allowed, 3 when the
/// service refused it (locked), 4 when the service is not reachable.
pub fn uninstall_check_cmd() -> i32 {
    let mut client = match connect() {
        Ok(client) => client,
        Err(e) => {
            eprintln!("lockdownd: the service is not reachable: {e}");
            return 4;
        }
    };
    match client.call(&Request::Change {
        change: Change::Uninstall,
    }) {
        Ok(Response::Ok) => 0,
        Ok(Response::Error { message }) => {
            eprintln!("lockdownd: uninstall refused: {message}");
            3
        }
        Ok(_) => {
            eprintln!("lockdownd: unexpected reply to uninstall-check");
            3
        }
        Err(e) => {
            eprintln!("lockdownd: {e}");
            4
        }
    }
}

/// The client for `status` and `uninstall-check`: token and socket live in the run dir.
fn connect() -> Result<lockdown_client::Client, String> {
    let token_path = run_dir().join(TOKEN_FILE);
    let token = fs::read_to_string(&token_path)
        .map_err(|e| format!("cannot read {}: {e}", token_path.display()))?;
    let socket_path = run_dir().join(SOCKET_FILE);
    lockdown_client::Client::connect_at(&socket_path.to_string_lossy(), token.trim())
        .map_err(|e| e.to_string())
}

/// One tick, with the events it emitted. A panic in the tick must never leave the daemon
/// quietly alive but not enforcing: the process exits and the watchdog restarts it (R36, R37).
fn tick_once(engine: &Mutex<Engine<LinuxPlatform>>, snapper: &mut LinuxPlatform) -> Vec<Event> {
    // Fix 7: the snapshot runs with the engine lock free, so a socket request never waits
    // for it; the lock is held only to decide and act.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::engine::tick_unlocked(engine, snapper)
    }));
    match result {
        Ok(events) => events,
        Err(_) => {
            eprintln!("lockdownd: the tick panicked; the watchdog restarts the service (R36)");
            std::process::exit(1);
        }
    }
}

/// One journal line per event.
fn describe(event: &Event) -> String {
    match event {
        Event::BlockStarted { id } => format!("block started: {id}"),
        Event::BlockEnded { id } => format!("block ended: {id}"),
        Event::BreakStarted { id } => format!("break started: {id}"),
        Event::BreakEnded { id } => format!("break ended: {id}"),
        Event::AppBlocked { name, path } => format!("app blocked: {name} ({path})"),
        Event::AllowanceStarted { id } => format!("allowance started: {id}"),
        Event::AllowanceEnded { id } => format!("allowance ended: {id}"),
        Event::TimeSynced => "trusted time synced".to_string(),
        Event::Tampered => "the stored state was tampered with".to_string(),
    }
}

/// Lock the engine even when a tick panicked before (a poisoned mutex still guards its data,
/// and enforcement must go on).
fn lock_engine(engine: &Mutex<Engine<LinuxPlatform>>) -> MutexGuard<'_, Engine<LinuxPlatform>> {
    engine
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Create `path` and force its mode.
fn make_dir(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// SIGTERM and SIGINT set this flag only; the main thread does the rest.
static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_signal: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::Relaxed);
}

/// Flag SIGTERM and SIGINT. The handler itself stores one atomic, nothing else.
fn install_signal_stop() {
    // `as *const ()` first: a direct cast of the function item into an integer warns.
    // SAFETY: signal installs a handler that only stores to a static AtomicBool, which is
    // async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
}

fn signal_stop() -> bool {
    SIGNAL_STOP.load(Ordering::Relaxed)
}

/// The state dir in this build. The env override exists only in a dev-escape build (R47).
#[cfg(feature = "dev-escape")]
fn state_dir() -> PathBuf {
    env_dir(STATE_DIR_ENV, STATE_DIR)
}

#[cfg(not(feature = "dev-escape"))]
fn state_dir() -> PathBuf {
    PathBuf::from(STATE_DIR)
}

/// The run dir in this build. The env override exists only in a dev-escape build (R47).
#[cfg(feature = "dev-escape")]
fn run_dir() -> PathBuf {
    env_dir(RUN_DIR_ENV, RUN_DIR)
}

#[cfg(not(feature = "dev-escape"))]
fn run_dir() -> PathBuf {
    PathBuf::from(RUN_DIR)
}

#[cfg(feature = "dev-escape")]
const STATE_DIR_ENV: &str = "LOCKDOWN_STATE_DIR";

#[cfg(feature = "dev-escape")]
const RUN_DIR_ENV: &str = "LOCKDOWN_RUN_DIR";

/// Read an override dir from `name`; empty or unset keeps `default`.
#[cfg(feature = "dev-escape")]
fn env_dir(name: &str, default: &str) -> PathBuf {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => PathBuf::from(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three commands parse, one argument each (R39).
    #[test]
    fn r39_argv_parses_the_three_commands() {
        let arg = |s: &str| s.to_string();
        assert_eq!(parse_args(&[arg("run")]), Some(Command::Run));
        assert_eq!(parse_args(&[arg("status")]), Some(Command::Status));
        assert_eq!(
            parse_args(&[arg("uninstall-check")]),
            Some(Command::UninstallCheck)
        );
    }

    /// No argument, an unknown one, an empty one, or an extra one is bad usage (R39).
    #[test]
    fn r39_argv_refuses_bad_usage() {
        let arg = |s: &str| s.to_string();
        assert_eq!(parse_args(&[]), None);
        assert_eq!(parse_args(&[arg("")]), None);
        assert_eq!(parse_args(&[arg("start")]), None);
        assert_eq!(parse_args(&[arg("run"), arg("extra")]), None);
        assert_eq!(parse_args(&[arg("run"), arg("run")]), None);
        assert_eq!(parse_args(&[arg("Run")]), None);
    }

    /// The shared pipe paths and the runner's defaults agree (R34, R39).
    #[test]
    fn r39_paths_match_the_shared_constants() {
        assert_eq!(
            Path::new(RUN_DIR).join(SOCKET_FILE),
            Path::new(lockdown_core::ipc::LINUX_SOCKET)
        );
        // The same path lockdown_client::read_token reads (R35).
        assert_eq!(
            Path::new(RUN_DIR).join(TOKEN_FILE),
            Path::new("/run/lockdown/token")
        );
    }

    /// In a dev-escape build the two dirs follow the env overrides; without them the constants
    /// stand (R47). The engine's scope env is never set here: unit tests share this process
    /// with the engine tests, which must not see a scope from the environment.
    #[cfg(feature = "dev-escape")]
    #[test]
    fn r47_env_dirs_override_the_defaults() {
        std::env::set_var(STATE_DIR_ENV, "/tmp/ld-state-test");
        std::env::set_var(RUN_DIR_ENV, "/tmp/ld-run-test");
        assert_eq!(state_dir(), PathBuf::from("/tmp/ld-state-test"));
        assert_eq!(run_dir(), PathBuf::from("/tmp/ld-run-test"));
        std::env::remove_var(STATE_DIR_ENV);
        std::env::remove_var(RUN_DIR_ENV);
        assert_eq!(state_dir(), PathBuf::from(STATE_DIR));
        assert_eq!(run_dir(), PathBuf::from(RUN_DIR));
        // An empty value counts as unset.
        std::env::set_var(STATE_DIR_ENV, " ");
        assert_eq!(state_dir(), PathBuf::from(STATE_DIR));
        std::env::remove_var(STATE_DIR_ENV);
    }
}
