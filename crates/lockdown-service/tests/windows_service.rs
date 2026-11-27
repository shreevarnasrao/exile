//! T20B integration tests: the `LockdownTest` service on the real Windows laptop
//! (R33, R36; R22, R40, R47).
//!
//! Run them with the documented command (the SSH session is admin, so install works):
//!
//! ```text
//! $env:LOCKDOWN_SERVICE_TESTS=1
//! cargo build -p ld-fixture
//! cargo test -p lockdown-service --features dev-escape -- --include-ignored --test-threads=1
//! ```
//!
//! Every test installs the dev-escape build as the `LockdownTest` service, works against it
//! over the pipe, and cleans up in every outcome through a guard with `Drop`: the service,
//! its tasks and SafeBoot keys, `%ProgramData%\LockdownTest` and `C:\lockdown-test` are all
//! removed again.
//!
//! The tests speak the pipe protocol directly: the service is a binary crate, so this test
//! cannot import `lockdown-client`; the protocol lives in `lockdown_core::ipc` and the wire
//! format is the same one the UI uses.
//!
//! The block lists name only the fixture copy under `C:\lockdown-test\`, so no other app on
//! the owner's machine is ever touched (R41, R47, docs/DECISIONS.md).

#![cfg(all(windows, feature = "dev-escape"))]

use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use lockdown_core::ipc::{self, Request, Response};
use lockdown_core::lock::Change;
use lockdown_core::model::{AppEntry, AppList, ListKind};
use sha2::{Digest, Sha256};

use windows_sys::Win32::Foundation::{
    ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
use windows_sys::Win32::System::Pipes::{SetNamedPipeHandleState, PIPE_READMODE_BYTE};

/// The dev-escape build installs itself as `LockdownTest` (R47).
const SERVICE: &str = "LockdownTest";
/// The fixture folder the tests clean up (R47).
const FIXTURE_DIR: &str = r"C:\lockdown-test";
/// The blocked app: a copy of the ld-fixture binary (R47).
const BLOCKED_EXE: &str = r"C:\lockdown-test\fixtures\blocked-app.exe";
const LIST_ID: &str = "l-test";
/// A test block may run on a hidden check list, the only kind of block list left (R2 addendum).
const CHECK_LIST_ID: &str = "check-l-test";
/// One reply line may not be longer than 1 MiB (R34).
const MAX_LINE: usize = 1024 * 1024;

fn data_dir() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    Path::new(&base).join(SERVICE)
}

fn token_path() -> PathBuf {
    data_dir().join("token")
}

/// The tests only run when the operator asked for them.
fn tests_enabled() -> bool {
    matches!(std::env::var("LOCKDOWN_SERVICE_TESTS").as_deref(), Ok("1"))
}

/// A `lockdownd.exe` from the cargo target dir of this test run.
fn target_exe(name: &str) -> PathBuf {
    // Walk up from this test exe (target/<profile>/deps): the binaries of the same
    // profile sit one folder up, so a --release test run uses release binaries.
    let mut dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    while let Some(folder) = dir {
        let path = folder.join(name);
        if path.exists() {
            return path;
        }
        dir = folder.parent().map(Path::to_path_buf);
    }
    panic!("{name} not found; build it first (cargo build -p ld-fixture)");
}

fn service_exe() -> PathBuf {
    target_exe("lockdownd.exe")
}

fn run_lockdownd(args: &[&str]) -> Output {
    Command::new(service_exe())
        .args(args)
        .output()
        .expect("lockdownd.exe runs")
}

fn out_text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

// ---------------------------------------------------------------- the pipe client

/// A minimal client of the UI pipe (R34): hello with the token, then request and reply.
struct PipeClient {
    write: std::fs::File,
    reader: std::io::BufReader<std::fs::File>,
}

impl PipeClient {
    /// One connection attempt. Retries only while every pipe instance is busy.
    fn try_connect(token: &str) -> Result<PipeClient, String> {
        let name: Vec<u16> = ipc::WINDOWS_PIPE.encode_utf16().chain([0]).collect();
        let deadline = Instant::now() + Duration::from_secs(2);
        let file = loop {
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                break handle;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            return Err(err.to_string());
        };
        let mode = PIPE_READMODE_BYTE;
        assert!(
            unsafe { SetNamedPipeHandleState(file, &mode, null(), null()) } != 0,
            "SetNamedPipeHandleState failed"
        );
        let file = unsafe { std::fs::File::from_raw_handle(file) };
        let reader = std::io::BufReader::new(
            file.try_clone()
                .map_err(|e| format!("cannot use the pipe for reading: {e}"))?,
        );
        let mut client = PipeClient {
            write: file,
            reader,
        };
        let hello = ipc::encode(&Request::Hello {
            protocol: ipc::PROTOCOL,
            token: token.to_string(),
        });
        client.send(&hello)?;
        match client.read_reply() {
            Response::Ok => Ok(client),
            other => Err(format!("the service refused hello: {other:?}")),
        }
    }

    fn connect(token: &str) -> PipeClient {
        PipeClient::try_connect(token).expect("the pipe answers")
    }

    fn send(&mut self, line: &str) -> Result<(), String> {
        self.write
            .write_all(line.as_bytes())
            .and_then(|()| self.write.flush())
            .map_err(|e| format!("the pipe write failed: {e}"))
    }

    /// Send one request, read one reply.
    fn call(&mut self, request: &Request) -> Response {
        let line = ipc::encode(request);
        self.send(&line).expect("the pipe stays writable");
        self.read_reply()
    }

    fn read_reply(&mut self) -> Response {
        let mut bytes = Vec::new();
        let mut one = [0u8; 1];
        loop {
            let n = self.reader.read(&mut one).expect("the pipe read works");
            assert!(n > 0, "the service closed the connection");
            if one[0] == b'\n' {
                break;
            }
            bytes.push(one[0]);
            assert!(bytes.len() <= MAX_LINE, "the reply is longer than 1 MiB");
        }
        let text = String::from_utf8(bytes).expect("the reply is UTF-8");
        ipc::decode(&text).expect("the reply decodes")
    }
}

// ---------------------------------------------------------------- the pieces

fn sha256_file(path: &str) -> String {
    let mut file = std::fs::File::open(path).expect("the fixture file opens");
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).expect("the fixture file reads");
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    hex::encode(hasher.finalize())
}

/// The block list entry: the fixture copy (R47). Matches by path (R43).
fn blocked_entry() -> AppEntry {
    AppEntry {
        path: BLOCKED_EXE.to_string(),
        name: "blocked-app.exe".to_string(),
        original_filename: None,
        product_name: None,
        sha256: Some(sha256_file(BLOCKED_EXE)),
        size: None,
        signer: None,
    }
}

/// Install as `LockdownTest`, wait for the token and the pipe, return the token.
fn install_service() -> String {
    // A previous crashed run must not block this one.
    cleanup_all();
    let out = run_lockdownd(&["install"]);
    assert!(out.status.success(), "install failed: {}", out_text(&out));
    let token = wait_for_token(Duration::from_secs(30));
    wait_for_pipe(&token, Duration::from_secs(30));
    token
}

fn wait_for_token(limit: Duration) -> String {
    let deadline = Instant::now() + limit;
    loop {
        if let Ok(text) = std::fs::read_to_string(token_path()) {
            let token = text.trim().to_string();
            if !token.is_empty() {
                return token;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the service never wrote {}",
            token_path().display()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// After a restart the service writes a new token: read it again until the pipe answers.
fn reconnect(limit: Duration) -> PipeClient {
    let deadline = Instant::now() + limit;
    loop {
        if let Ok(text) = std::fs::read_to_string(token_path()) {
            if let Ok(client) = PipeClient::try_connect(text.trim()) {
                return client;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the restarted service never answered"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn wait_for_pipe(token: &str, limit: Duration) -> PipeClient {
    let deadline = Instant::now() + limit;
    loop {
        if let Ok(client) = PipeClient::try_connect(token) {
            return client;
        }
        assert!(Instant::now() < deadline, "the pipe never came up");
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// The service needs trusted time before it accepts StartTest or StartNow (R23, R24).
fn wait_time_ready(client: &mut PipeClient) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Response::Status { status } = client.call(&Request::GetStatus) {
            if status.time_ok {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the service has no trusted time within 60 s"
        );
        std::thread::sleep(Duration::from_millis(1000));
    }
}

/// Copy the fixture binary into the fixture folder (R47).
fn make_fixture() {
    let fixtures_dir = std::path::Path::new(BLOCKED_EXE)
        .parent()
        .expect("the fixture path has a parent");
    std::fs::create_dir_all(fixtures_dir).expect("the fixture folder is created");
    std::fs::copy(target_exe("ld-fixture.exe"), BLOCKED_EXE).expect("the fixture copy works");
}

/// Create a list and start one block on it. A test block runs on a hidden check list that
/// blocks the fixture. A real block runs only on the one allow list (R2 addendum, 24 Nov
/// 2026); here it allows nothing, so the fixture in the test scope is killed too (R47).
fn start_block(client: &mut PipeClient, change: Change) {
    let list = if matches!(change, Change::StartNow { .. }) {
        AppList {
            id: LIST_ID.to_string(),
            name: "integration".to_string(),
            kind: ListKind::Allow,
            apps: vec![],
        }
    } else {
        AppList {
            id: CHECK_LIST_ID.to_string(),
            name: "integration".to_string(),
            kind: ListKind::Block,
            apps: vec![blocked_entry()],
        }
    };
    assert_eq!(
        client.call(&Request::Change {
            change: Change::CreateList { list },
        }),
        Response::Ok
    );
    assert_eq!(
        client.call(&Request::Change { change }),
        Response::Ok,
        "the block starts"
    );
}

/// The pid of the service process, from the process list.
fn service_pid() -> Option<u32> {
    let out = Command::new("tasklist.exe")
        .args([
            "/FI",
            &format!("SERVICES eq {SERVICE}"),
            "/FO",
            "CSV",
            "/NH",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|line| line.contains("lockdownd.exe"))?;
    let mut parts = line.split("\",\"");
    let name = parts.next()?;
    debug_assert!(name.contains("lockdownd.exe"));
    let pid = parts.next()?.trim_matches('"');
    pid.trim().parse().ok()
}

/// Before any block: the fixture copy runs and stays alive, so a later exit is the service's
/// doing. (The old check ran after the block started and raced the 500 ms tick: R52.)
fn assert_fixture_stays_alive() {
    let mut child = Command::new(BLOCKED_EXE)
        .arg("nowindow")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the fixture app starts");
    std::thread::sleep(Duration::from_millis(1500));
    let alive = child.try_wait().expect("try_wait works").is_none();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        alive,
        "the fixture app exited by itself with no block running"
    );
}

/// Start the blocked app without a window and watch the service kill it (R33, R47).
fn assert_service_kills_it() {
    let mut child = Command::new(BLOCKED_EXE)
        .arg("nowindow")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the blocked app starts");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if child.try_wait().expect("try_wait works").is_some() {
            return; // the service stopped it
        }
        if Instant::now() >= deadline {
            // Leave nothing running behind a failed test.
            let _ = child.kill();
            let _ = child.wait();
            panic!("the service did not kill the blocked app within 3 s");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Everything the tests may have created, removed; safe to call twice.
fn cleanup_all() {
    // The service log goes with the data dir; print its tail first so a failure can be read.
    if let Ok(log) = std::fs::read_to_string(data_dir().join("service.log")) {
        let lines: Vec<&str> = log.lines().collect();
        let from = lines.len().saturating_sub(40);
        println!("--- service.log tail ---\n{}", lines[from..].join("\n"));
    }
    // When the service still answers, free the lock and let it release everything (R22).
    if let Ok(text) = std::fs::read_to_string(token_path()) {
        let token = text.trim().to_string();
        if !token.is_empty() {
            if let Ok(mut client) = PipeClient::try_connect(&token) {
                let _ = client.call(&Request::DevEscape);
                let _ = client.call(&Request::Change {
                    change: Change::Uninstall,
                });
            }
        }
    }
    let _ = Command::new("sc.exe").args(["stop", SERVICE]).output();
    wait_service_gone(Duration::from_secs(15));
    let _ = Command::new("sc.exe").args(["delete", SERVICE]).output();
    // The task's service DACL gives nobody delete rights, so an `sc delete` from a
    // plain admin is refused. The real uninstaller takes ownership first (R33, R47).
    if std::path::Path::new(&service_exe()).exists() {
        let _ = run_lockdownd(&["uninstall"]);
    }
    for task in [format!("{SERVICE} Watchdog"), format!("{SERVICE} Boot")] {
        let _ = Command::new("schtasks.exe")
            .args(["/Delete", "/F", "/TN", &task])
            .output();
    }
    for profile in ["Minimal", "Network"] {
        let _ = Command::new("reg.exe")
            .args([
                "delete",
                &format!(r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\{profile}\{SERVICE}"),
                "/f",
            ])
            .output();
    }
    let _ = std::fs::remove_dir_all(data_dir());
    let _ = std::fs::remove_dir_all(FIXTURE_DIR);
}

fn wait_service_gone(limit: Duration) {
    let deadline = Instant::now() + limit;
    while service_pid().is_some() {
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Cleanup runs on every outcome: pass, assertion failure or panic.
struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        cleanup_all();
    }
}

// ---------------------------------------------------------------- the tests

/// R33: the service runs as SYSTEM, enforces a block list, and stops the blocked app.
#[test]
#[ignore]
fn r33_service_enforces() {
    if !tests_enabled() {
        println!("skipped: set LOCKDOWN_SERVICE_TESTS=1 to run");
        return;
    }
    let _cleanup = Cleanup;
    let token = install_service();
    make_fixture();
    assert_fixture_stays_alive();
    let mut client = PipeClient::connect(&token);
    wait_time_ready(&mut client);

    start_block(
        &mut client,
        Change::StartTest {
            list_id: CHECK_LIST_ID.to_string(),
            minutes: 5,
            id: "t33".to_string(),
        },
    );
    assert_service_kills_it();
}

/// R36: a killed service process runs again within 70 s.
#[test]
#[ignore]
fn r36_watchdog_restarts() {
    if !tests_enabled() {
        println!("skipped: set LOCKDOWN_SERVICE_TESTS=1 to run");
        return;
    }
    let _cleanup = Cleanup;
    let token = install_service();
    make_fixture();
    let mut client = PipeClient::connect(&token);
    wait_time_ready(&mut client);
    start_block(
        &mut client,
        Change::StartTest {
            list_id: CHECK_LIST_ID.to_string(),
            minutes: 5,
            id: "t36".to_string(),
        },
    );

    let pid = service_pid().expect("the service process is running");
    let out = Command::new("taskkill.exe")
        .args(["/F", "/PID", &pid.to_string()])
        .output()
        .expect("taskkill runs");
    assert!(out.status.success(), "taskkill failed: {}", out_text(&out));

    // The failure actions restart it after 1 s; the watchdog task would catch it within a
    // minute even without them (R36).
    let deadline = Instant::now() + Duration::from_secs(70);
    loop {
        match service_pid() {
            Some(new_pid) if new_pid != pid => {
                println!("the service is back as pid {new_pid}");
                return;
            }
            _ => {}
        }
        assert!(
            Instant::now() < deadline,
            "the service did not come back within 70 s"
        );
        std::thread::sleep(Duration::from_millis(2000));
    }
}

/// R22: while a block runs, the machine does not let go: uninstall-check says locked and a
/// stop request does not stop the service. The escape ends it, and then uninstall works.
#[test]
#[ignore]
fn r22_locked_actions_fail() {
    if !tests_enabled() {
        println!("skipped: set LOCKDOWN_SERVICE_TESTS=1 to run");
        return;
    }
    let _cleanup = Cleanup;
    let token = install_service();
    make_fixture();
    let mut client = PipeClient::connect(&token);
    wait_time_ready(&mut client);
    start_block(
        &mut client,
        Change::StartNow {
            list_id: LIST_ID.to_string(),
            minutes: 5,
            id: "s22".to_string(),
        },
    );
    // StartNow (not a test block): only a real block locks the machine (R22, R31), and the
    // dev-escape cap allows 5 minutes (R40).

    let out = run_lockdownd(&["uninstall-check"]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "uninstall-check must report locked (3): {}",
        out_text(&out)
    );

    let out = Command::new("sc.exe")
        .args(["stop", SERVICE])
        .output()
        .expect("sc.exe runs");
    println!("sc stop said: {}", out_text(&out).trim());
    // A stop that went through would leave the service stopping or stopped; the state must
    // still be RUNNING while locked (R22).
    std::thread::sleep(Duration::from_millis(1500));
    let out = Command::new("sc.exe")
        .args(["query", SERVICE])
        .output()
        .expect("sc.exe runs");
    let text = out_text(&out);
    assert!(
        text.contains("RUNNING"),
        "the service must still be RUNNING while locked (R22): {text}"
    );

    // R52 regression (lead review): killing the service and uninstalling at once must not
    // pass. Before the fix, an unreachable pipe counted as "not locked".
    let pid = service_pid().expect("the service runs");
    let _ = Command::new("taskkill.exe")
        .args(["/F", "/PID", &pid.to_string()])
        .output();
    let out = run_lockdownd(&["uninstall"]);
    assert_ne!(
        out.status.code(),
        Some(0),
        "uninstall right after killing the service must fail while locked: {}",
        out_text(&out)
    );
    assert!(
        Command::new("sc.exe")
            .args(["query", SERVICE])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false),
        "the service must still be installed"
    );
    let mut client = reconnect(Duration::from_secs(90));
    wait_time_ready(&mut client);

    // The escape cancels the young block (R40), and then the real uninstall passes (R22).
    assert_eq!(client.call(&Request::DevEscape), Response::Ok);
    let out = run_lockdownd(&["uninstall"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "uninstall must succeed after the escape: {}",
        out_text(&out)
    );
    // The service marks itself for delete and exits; give the SCM a moment to drop it.
    wait_service_gone(Duration::from_secs(15));
    assert!(
        service_pid().is_none(),
        "the service is gone after uninstall"
    );
    assert!(
        !token_path().exists(),
        "the data directory is gone after uninstall"
    );
    for task in [format!("{SERVICE} Watchdog"), format!("{SERVICE} Boot")] {
        let out = Command::new("schtasks.exe")
            .args(["/Query", "/TN", &task])
            .output()
            .expect("schtasks runs");
        assert!(!out.status.success(), "the task {task} must be gone");
    }
}
