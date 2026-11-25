//! T21B: the `lockdownd` binary end to end on Linux, dev-escape build (R37, R22, R47).
//!
//! Each test starts `lockdownd run` as a child with the state and run dirs pointed at temp
//! folders and the engine scope pointed at the Linux fixture folder `/var/lib/lockdown-test/
//! fixtures/`, then talks to it through the same pipe the UI uses. As the normal user is fine:
//! the service only ever kills processes under the fixture folder. r36 (systemd restart) is
//! covered by `Restart=always` and tested in T23; every fixture this file makes is removed at
//! the end, on failure included.

#![cfg(all(target_os = "linux", feature = "dev-escape"))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use lockdown_client::Client;
use lockdown_core::ipc::{Request, Response};
use lockdown_core::lock::Change;
use lockdown_core::model::{AppList, ListKind};

/// The Linux fixture folder the dev-escape scope points at (R47, docs/DECISIONS.md).
const FIXTURE_ROOT: &str = "/var/lib/lockdown-test/fixtures";
/// How long the tests wait for the daemon's trusted time (the VM needs its NTP answer).
const TIME_LIMIT: Duration = Duration::from_secs(60);
/// How long the tests wait for the socket to appear after the daemon starts.
const SOCKET_LIMIT: Duration = Duration::from_secs(15);
/// r37 gives a killed app this long to die.
const KILL_LIMIT: Duration = Duration::from_secs(3);

/// R37: the service keeps enforcing with no UI ever connected. A block list holds a copy of
/// sleep under the fixture scope; the copy is killed within 3 s while the original outside the
/// scope is never killed (R47), then the test block is cancelled.
#[test]
fn r37_enforce_without_ui() {
    let fixture = FixtureGuard::new("r37");
    let state = DirGuard::at("r37-state");
    let run = DirGuard::at("r37-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);

    wait_time_ok(&mut client);

    // The blocked app: a copy of sleep under the scope, so the rest of the box is untouched.
    let blocked_app = fixture.path().join("blocked-app");
    fs::copy(sleep_bin(), &blocked_app).expect("copying sleep into the fixture dir works");
    let list = AppList {
        id: "check-r37l".to_string(),
        name: "t21b blocked".to_string(),
        kind: ListKind::Block,
        apps: vec![lockdown_client::app_entry(&blocked_app.to_string_lossy())
            .expect("the fixture file exists")],
    };
    assert_eq!(
        client
            .call(&Request::Change {
                change: Change::CreateList { list }
            })
            .expect("the service answers"),
        Response::Ok
    );

    // A sleep outside the scope, alive while the block enforces: never killed (R47).
    let mut outside = Command::new(sleep_bin())
        .arg("300")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .expect("the outside sleep starts");

    assert_eq!(
        client
            .call(&Request::Change {
                change: Change::StartTest {
                    list_id: "check-r37l".to_string(),
                    minutes: 5,
                    id: "r37t".to_string(),
                }
            })
            .expect("the service answers"),
        Response::Ok
    );

    // The blocked copy: dead within 3 s (R37, with no UI connected ever).
    let mut blocked = Command::new(&blocked_app)
        .arg("300")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the blocked app starts");
    assert!(
        exits_within(&mut blocked, KILL_LIMIT),
        "the service must kill the in-scope blocked app within 3 s (R37)"
    );
    assert!(
        !exits_within(&mut outside, Duration::from_millis(200)),
        "a process outside the fixture scope is never killed (R47)"
    );

    assert_eq!(
        client
            .call(&Request::Change {
                change: Change::CancelTest {
                    id: "r37t".to_string()
                }
            })
            .expect("the service answers"),
        Response::Ok
    );
    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
    let _ = outside.kill();
    let _ = outside.wait();
}

/// R22: while a block runs the service refuses Uninstall (the prerm's check exits 3); after the
/// dev escape it allows it (0).
#[test]
fn r22_locked_actions_fail() {
    let state = DirGuard::at("r22-state");
    let run = DirGuard::at("r22-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);

    wait_time_ok(&mut client);

    // Something to point the block at: a real file in the state dir, so app_entry can hash it.
    let dummy = state.path().join("dummy-app");
    fs::write(&dummy, b"#!/bin/sh\nsleep 300\n").expect("the dummy app writes");

    assert_eq!(
        client
            .call(&Request::Change {
                change: Change::CreateList {
                    list: AppList {
                        id: "r22l".to_string(),
                        name: "t21b locked".to_string(),
                        kind: ListKind::Allow,
                        apps: vec![lockdown_client::app_entry(&dummy.to_string_lossy())
                            .expect("the dummy file exists")],
                    }
                }
            })
            .expect("the service answers"),
        Response::Ok
    );
    assert_eq!(
        client
            .call(&Request::Change {
                change: Change::StartNow {
                    list_id: "r22l".to_string(),
                    minutes: 2,
                    id: "r22s".to_string(),
                }
            })
            .expect("the service answers"),
        Response::Ok
    );

    // While locked the uninstall check must be refused with exit 3 (R22).
    let mut check = spawn_subcommand(&state, &run, "uninstall-check");
    assert_eq!(
        check.wait().expect("the subcommand waits").code(),
        Some(3),
        "uninstall must be refused while a block runs (R22)"
    );

    // The dev escape cancels the young block; then the check passes with exit 0 (R40, R47).
    assert_eq!(
        client
            .call(&Request::DevEscape)
            .expect("the service answers"),
        Response::Ok
    );
    let mut check = spawn_subcommand(&state, &run, "uninstall-check");
    assert_eq!(
        check.wait().expect("the subcommand waits").code(),
        Some(0),
        "after the dev escape the uninstall check must pass"
    );

    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// One `lockdownd run` child on the given temp dirs, in the dev-escape scope (R47).
fn spawn_daemon(state: &DirGuard, run: &DirGuard) -> DaemonGuard {
    let child = Command::new(env!("CARGO_BIN_EXE_lockdownd"))
        .arg("run")
        .env("LOCKDOWN_STATE_DIR", state.path())
        .env("LOCKDOWN_RUN_DIR", run.path())
        .env("LOCKDOWN_DEV_ESCAPE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("the lockdownd binary starts");
    DaemonGuard(child)
}

/// A `lockdownd` subcommand child on the same temp dirs, so it finds socket and token.
fn spawn_subcommand(state: &DirGuard, run: &DirGuard, command: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_lockdownd"))
        .arg(command)
        .env("LOCKDOWN_STATE_DIR", state.path())
        .env("LOCKDOWN_RUN_DIR", run.path())
        .env("LOCKDOWN_DEV_ESCAPE", "1")
        .stdin(Stdio::null())
        .spawn()
        .expect("the lockdownd subcommand starts")
}

/// Wait for the socket, read the token from the run dir, and say hello.
fn connect_daemon(run: &DirGuard) -> Client {
    let socket_path = run.path().join("lockdown.sock");
    let deadline = Instant::now() + SOCKET_LIMIT;
    loop {
        if is_socket(&socket_path) {
            let token = fs::read_to_string(run.path().join("token"))
                .expect("the daemon wrote the token file (R35)");
            if let Ok(client) = Client::connect_at(&socket_path.to_string_lossy(), token.trim()) {
                return client;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the daemon never served {}",
            socket_path.display()
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// Poll the status until trusted time is known; without it StartTest and StartNow fail (R23).
fn wait_time_ok(client: &mut Client) {
    let deadline = Instant::now() + TIME_LIMIT;
    loop {
        match client.call(&Request::GetStatus) {
            Ok(Response::Status { status }) if status.time_ok => return,
            Ok(_) => {}
            Err(e) => panic!("the status call failed: {e}"),
        }
        assert!(
            Instant::now() < deadline,
            "the daemon never got trusted time (R23)"
        );
        thread::sleep(Duration::from_millis(250));
    }
}

/// True when `child` is gone within `limit`.
fn exits_within(child: &mut Child, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait().expect("try_wait works") {
            Some(_status) => return true,
            None if Instant::now() >= deadline => return false,
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// SIGTERM the daemon and wait: run() must exit 0 (R36).
fn stop_gracefully(daemon: &mut DaemonGuard) -> bool {
    // SAFETY: kill sends one signal to the daemon's pid.
    unsafe { libc::kill(daemon.pid() as libc::pid_t, libc::SIGTERM) };
    match daemon.wait() {
        Some(status) => status.code() == Some(0),
        None => false,
    }
}
fn is_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    fs::metadata(path)
        .map(|meta| meta.file_type().is_socket())
        .unwrap_or(false)
}

fn sleep_bin() -> PathBuf {
    if Path::new("/bin/sleep").is_file() {
        PathBuf::from("/bin/sleep")
    } else {
        PathBuf::from("/usr/bin/sleep")
    }
}

fn user_name() -> String {
    if let Ok(out) = Command::new("id").arg("-un").output() {
        if out.status.success() {
            let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !name.is_empty() {
                return name;
            }
        }
    }
    std::env::var("USER").unwrap_or_else(|_| "ci".to_string())
}

/// A temp folder for the daemon's state or run dir, removed on drop, failures included.
struct DirGuard {
    path: PathBuf,
}

impl DirGuard {
    fn at(name: &str) -> DirGuard {
        let path =
            std::env::temp_dir().join(format!("lockdown-t21b-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        DirGuard { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// The fixture folder of the r37 run: `/var/lib/lockdown-test/fixtures/<tag>/` under the scope,
/// created through sudo and owned by the test user. The drop always removes the fixture dir
/// (the task's cleanup rule); only r37 in this file uses it, so no parallel test is hurt.
/// The fixture root is shared by every test in this file, and each guard removes it on drop,
/// so the tests run one at a time (R52, P1 finding: parallel runs broke each other).
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct FixtureGuard {
    path: PathBuf,
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl FixtureGuard {
    fn new(tag: &str) -> FixtureGuard {
        let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let status = Command::new("sudo")
            .args(["install", "-d", "-o", &user_name(), FIXTURE_ROOT])
            .status()
            .expect("sudo runs on the test VM");
        assert!(
            status.success(),
            "sudo install -d -o $USER {FIXTURE_ROOT} failed"
        );
        let path = PathBuf::from(FIXTURE_ROOT).join(tag);
        fs::create_dir_all(&path).expect("the fixture dir is creatable");
        FixtureGuard {
            path,
            _serial: serial,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        // The per-test folder is the user's; then the scope folder too: sudo must do the last
        // unlink because /var/lib/lockdown-test is root owned (plain remove_dir_all here would
        // stop at an empty fixtures/).
        let _ = fs::remove_dir_all(&self.path);
        let _ = Command::new("sudo")
            .args(["rm", "-rf", FIXTURE_ROOT])
            .status();
    }
}

/// The running daemon; killed and reaped on drop, so no failed assert leaves one behind.
struct DaemonGuard(Child);

impl DaemonGuard {
    fn pid(&self) -> u32 {
        self.0.id()
    }

    /// Reap the daemon after a signal the test sent itself.
    fn wait(&mut self) -> Option<std::process::ExitStatus> {
        self.0.wait().ok()
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
