//! `lockdownd install`, `ensure`, `uninstall` and `uninstall-check` (R33, R36; R22, R47).
//!
//! `install` runs from an elevated console (the SSH session on the test laptop has one). It
//! creates the service with auto start and LocalSystem, sets the failure actions (restart
//! after 1 s, three times, reset 60 s, also on non-crash failures), a DACL that lets SYSTEM
//! start, stop and pause the service while admins and users may only query it, the Safe Mode
//! service keys, the two SYSTEM watchdog tasks, the data directory with its ACL, the
//! SYSTEM-only key file, and then starts the service.
//!
//! `ensure` is the watchdog's job (R36): it starts the service when it exists and is not
//! running. A release `uninstall` always refuses (owner, 25 Nov 2026). A dev-escape test build
//! asks the service through the pipe (R22: refused while locked), then
//! deletes the tasks, the SafeBoot keys, the service and the data directory.
//! `uninstall-check` answers 3 in a release build; in a test build 0 not locked, 3 locked,
//! 4 unreachable.

use std::io::{self, Read as _, Write as _};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use lockdown_core::ipc::{self, Request, Response};
use lockdown_core::lock::Change;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_NOT_ALL_ASSIGNED,
    ERROR_PIPE_BUSY, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_EXISTS, ERROR_SERVICE_NOT_ACTIVE, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE,
    INVALID_HANDLE_VALUE, LUID,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorDacl, LookupPrivilegeValueW,
    DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Pipes::{SetNamedPipeHandleState, PIPE_READMODE_BYTE};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, SetServiceObjectSecurity, StartServiceW,
    SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONSW, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::service::{data_dir, token_path, SERVICE_NAME};

/// The service DACL (R33): SYSTEM may start, stop and pause it; admins, interactive and
/// service users may only query it. Nobody may reconfigure or delete it through this DACL.
const SDDL_SERVICE: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
/// The data directory DACL (R35): SYSTEM everything; admins and users read and traverse only.
const SDDL_DATA_DIR: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GRGX;;;BA)(A;OICI;GRGX;;;BU)";
/// The store key file DACL (R35): SYSTEM only.
const SDDL_KEY: &str = "D:P(A;;GA;;;SY)";
/// The data directory DACL during an uninstall: the administrator takes the folder back so
/// it and its files can be removed (the installer is the folder's owner).
const SDDL_UNINSTALL_DIR: &str = "D:P(A;OICI;GA;;;BA)(A;OICI;GA;;;SY)";

/// The failure actions delay: restart after 1 s, three times, counted fresh after 60 s.
const FAILURE_DELAY_MS: u32 = 1000;
const FAILURE_RESET_S: u32 = 60;

/// RT5W-01: true when `exe` sits inside one of the Program Files folders. The compare is
/// case-insensitive with `/` treated as `\`, and the exe must start with the folder followed
/// by a `\`, so `C:\Program Files\LockdownX\...` only matches the `C:\Program Files\LockdownX`
/// folder and `C:\Program FilesX\a.exe` never matches `C:\Program Files`.
#[cfg_attr(feature = "dev-escape", allow(dead_code))]
fn in_program_files(exe: &str, program_files: &[String]) -> bool {
    let exe_key = exe.replace('/', "\\").to_ascii_lowercase();
    program_files.iter().any(|folder| {
        let mut prefix = folder.replace('/', "\\").to_ascii_lowercase();
        while prefix.ends_with('\\') {
            prefix.pop();
        }
        if prefix.is_empty() {
            return false;
        }
        prefix.push('\\');
        exe_key.starts_with(&prefix)
    })
}

/// The Program Files folders from the environment; unset or empty variables are skipped.
#[cfg_attr(feature = "dev-escape", allow(dead_code))]
fn program_files_folders() -> Vec<String> {
    ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .filter(|value| !value.is_empty())
        .collect()
}

/// `lockdownd install`: create everything and start the service. Returns the exit code.
pub fn install() -> i32 {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            eprintln!("lockdownd install: cannot find the running exe: {e}");
            return 1;
        }
    };

    // RT5W-01: the service's own re-arm runs this exe as SYSTEM, so it must live in a folder
    // only administrators can change. Before anything else is created, refuse any other
    // placement. (Under dev-escape the test service installs from the build folder, so the
    // check is skipped there.)
    #[cfg(not(feature = "dev-escape"))]
    {
        let folders = program_files_folders();
        if !in_program_files(&exe.to_string_lossy(), &folders) {
            eprintln!(
                "lockdownd install: Lockdown must run from a folder only administrators can change. Put the three files in C:\\Program Files\\Lockdown and run install again."
            );
            return 2;
        }
    }

    // An update over an installed Lockdown: the installer has already put the new files next
    // to (renamed) running ones. The running service restarts into the new lockdownd.exe by
    // itself (service.rs watches its own file), so nothing is removed or loosened here: the
    // service, its ACLs, the data and the lock state stay as they are; only the start is made
    // sure. A refused "already exists" would stop every update.
    if service_exists() {
        let code = ensure();
        if code == 0 {
            println!("updated {SERVICE_NAME}; the service restarts into the new files by itself");
        }
        return code;
    }

    // The data directory comes first, but its key file must exist BEFORE the directory ACL
    // is applied: after that only SYSTEM may create files in it (R35), and the installer is
    // not SYSTEM.
    let dir = data_dir();
    if let Err(err) = std::fs::create_dir_all(&dir) {
        eprintln!("lockdownd install: cannot create {}: {err}", dir.display());
        return 1;
    }
    let key = dir.join("key");
    if let Err(err) = prepare_key_file(&key).and_then(|()| set_dir_acl(&dir)) {
        eprintln!("lockdownd install: cannot prepare {}: {err}", dir.display());
        return 1;
    }

    // The admin check rides here: only an elevated caller can open the SCM for creating.
    let mut undo = Undo::default();
    let service = match create_service(&exe) {
        Ok(handle) => handle,
        Err(err) => {
            report_create_error(&err);
            return 1;
        }
    };
    undo.service = true;

    if let Err(err) = set_failure_actions(service).and_then(|()| set_service_dacl(service)) {
        eprintln!("lockdownd install: cannot configure the service: {err}");
        undo.run(&dir);
        return 1;
    }
    if let Err(err) = write_safe_mode_keys() {
        eprintln!("lockdownd install: cannot write the SafeBoot keys: {err}");
        undo.safe_mode = true;
        undo.run(&dir);
        return 1;
    }
    undo.safe_mode = true;
    if let Err(err) = create_watchdog_tasks(&exe) {
        eprintln!("lockdownd install: cannot create the watchdog tasks: {err}");
        undo.tasks = true;
        undo.run(&dir);
        return 1;
    }
    undo.tasks = true;

    if let Err(err) = start_service(service) {
        eprintln!("lockdownd install: cannot start the service: {err}");
        undo.run(&dir);
        return 1;
    }
    println!("installed {SERVICE_NAME}; data in {}", dir.display());
    0
}

fn report_create_error(err: &io::Error) {
    if err.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) {
        eprintln!(
            "lockdownd install: the service {SERVICE_NAME} already exists; run `lockdownd uninstall` first"
        );
    } else if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
        eprintln!("lockdownd install: administrator rights are required");
    } else {
        eprintln!("lockdownd install: cannot create the service {SERVICE_NAME}: {err}");
    }
}

/// True when the Lockdown service is installed (an update, not a first install).
fn service_exists() -> bool {
    let Ok(scm) = open_scm(SC_MANAGER_CONNECT) else {
        return false;
    };
    let name = wide(SERVICE_NAME);
    let svc = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS) };
    unsafe { CloseServiceHandle(scm) };
    if svc.is_null() {
        return false;
    }
    unsafe { CloseServiceHandle(svc) };
    true
}

/// `lockdownd ensure` (R36): when the service exists and is not running, start it.
pub fn ensure() -> i32 {
    let scm = match open_scm(SC_MANAGER_CONNECT) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("lockdownd ensure: cannot open the service manager: {err}");
            return 1;
        }
    };
    let name = wide(SERVICE_NAME);
    let svc = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_START) };
    let open_err = io::Error::last_os_error();
    unsafe { CloseServiceHandle(scm) };
    if svc.is_null() {
        // Not installed: nothing for the watchdog to do. Any other failure (access denied,
        // for example) is an error, never "not installed" (R52, lead review).
        if open_err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return 0;
        }
        eprintln!("lockdownd ensure: cannot open the service: {open_err}");
        return 1;
    }
    let mut status = service_status_zeroed();
    if unsafe { QueryServiceStatus(svc, &mut status) } == 0 {
        let err = io::Error::last_os_error();
        unsafe { CloseServiceHandle(svc) };
        eprintln!("lockdownd ensure: cannot query the service: {err}");
        return 1;
    }
    if status.dwCurrentState == SERVICE_RUNNING || status.dwCurrentState == SERVICE_START_PENDING {
        unsafe { CloseServiceHandle(svc) };
        return 0;
    }
    let ok = unsafe { StartServiceW(svc, 0, null()) };
    let err = io::Error::last_os_error();
    unsafe { CloseServiceHandle(svc) };
    if ok == 0 {
        eprintln!("lockdownd ensure: cannot start the service: {err}");
        return 1;
    }
    0
}

/// `lockdownd uninstall` (R22): refuse while locked through the pipe, then remove everything.
///
/// Fail closed (lead review): a service that does not answer is not proof that no block runs,
/// because an admin can kill the service process and run `uninstall` before the SCM restarts
/// it. So an unreachable service is started again and asked for up to 30 s. Only when no
/// saved state exists at all (a fresh or never-started install) may an unreachable service be
/// removed.
pub fn uninstall() -> i32 {
    if !cfg!(feature = "dev-escape") {
        eprintln!("lockdownd uninstall: {NEVER_REMOVED}");
        return 3;
    }
    let deadline = Instant::now() + UNINSTALL_WAIT;
    loop {
        match ask_uninstall() {
            Some(true) => break,
            Some(false) => return 3,
            None if !has_saved_state(&data_dir()) => break,
            None if Instant::now() >= deadline => {
                eprintln!(
                    "lockdownd uninstall: the Lockdown service does not answer and saved blocks \
                     may exist; start the service and try again"
                );
                return 4;
            }
            None => {
                let _ = ensure();
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    remove_install(&data_dir());
    println!("uninstalled {SERVICE_NAME}");
    0
}

/// Owner rule (25 Nov 2026): a release build is never removed, with or without a block. It
/// does not ask the service, so a stopped or killed service opens nothing either. Only a
/// dev-escape test build (never shipped, R40) keeps the R22 path for CI's test service.
const NEVER_REMOVED: &str = "Lockdown cannot be stopped or uninstalled, with or without a block.";

/// How long `uninstall` waits for an unreachable service to come back.
const UNINSTALL_WAIT: Duration = Duration::from_secs(30);

/// Ask the service whether uninstall is allowed: `Some(true)` yes, `Some(false)` refused (any
/// answer other than Ok, an error reply included), `None` the service cannot be reached.
fn ask_uninstall() -> Option<bool> {
    let token = read_token().ok()?;
    let mut client = PipeClient::connect(&token).ok()?;
    match client.call(&Request::Change {
        change: Change::Uninstall,
    }) {
        Ok(Response::Ok) => Some(true),
        Ok(answer) => {
            eprintln!("lockdownd uninstall: the service refused: {answer:?}");
            Some(false)
        }
        Err(_) => None,
    }
}

/// True when the data dir holds a saved state copy (R35 file names).
fn has_saved_state(dir: &Path) -> bool {
    dir.join("state.lds").exists() || dir.join("state.bak.lds").exists()
}

/// `lockdownd uninstall-check`: 0 when not locked, 3 when locked, 4 when unreachable.
pub fn uninstall_check() -> i32 {
    if !cfg!(feature = "dev-escape") {
        println!("{NEVER_REMOVED}");
        return 3;
    }
    let token = match read_token() {
        Ok(token) => token,
        Err(err) => {
            eprintln!("lockdownd uninstall-check: {err}");
            return 4;
        }
    };
    let mut client = match PipeClient::connect(&token) {
        Ok(client) => client,
        Err(err) => {
            eprintln!("lockdownd uninstall-check: cannot reach the service: {err}");
            return 4;
        }
    };
    match client.call(&Request::GetStatus) {
        Ok(Response::Status { status }) => {
            if status.locked {
                println!("locked");
                3
            } else {
                println!("not locked");
                0
            }
        }
        Ok(other) => {
            eprintln!("lockdownd uninstall-check: the service answered {other:?}");
            4
        }
        Err(err) => {
            eprintln!("lockdownd uninstall-check: cannot reach the service: {err}");
            4
        }
    }
}

/// Applied on the ok path of `uninstall`: the tasks, the SafeBoot keys, the service, the
/// data directory. Every step reports and goes on, so a half-cleaned machine gets a second
/// chance by running `uninstall` again.
fn remove_install(dir: &Path) {
    delete_watchdog_tasks();
    delete_safe_mode_keys();
    stop_and_delete_service();
    // The data directory's DACL (R35) allows nobody but SYSTEM to change or delete it. The
    // uninstaller created that folder, so it is its owner and may rewrite the DACL first;
    // the files inside then go through the parent's delete-child right.
    let unlocked = set_path_acl(dir, SDDL_UNINSTALL_DIR);
    if let Err(err) = std::fs::remove_dir_all(dir) {
        if err.kind() != io::ErrorKind::NotFound {
            let note = match unlocked {
                Ok(()) => String::new(),
                Err(e) => format!(" (the folder's DACL could not be opened either: {e})"),
            };
            eprintln!(
                "lockdownd uninstall: cannot remove {}: {err}{}",
                dir.display(),
                note
            );
        }
    }
}

/// The pieces `install` undoes when a later step fails.
#[derive(Default)]
struct Undo {
    tasks: bool,
    safe_mode: bool,
    service: bool,
}

impl Undo {
    fn run(&mut self, dir: &Path) {
        if self.tasks {
            delete_watchdog_tasks();
        }
        if self.safe_mode {
            delete_safe_mode_keys();
        }
        if self.service {
            stop_and_delete_service();
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

// ---------------------------------------------------------------- service manager pieces

fn open_scm(access: u32) -> io::Result<SC_HANDLE> {
    let handle = unsafe { OpenSCManagerW(null(), null(), access) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

/// Create the service: own process, auto start, LocalSystem, binary `"<exe>" service`.
fn create_service(exe: &Path) -> io::Result<SC_HANDLE> {
    let scm = open_scm(SC_MANAGER_CREATE_SERVICE)?;
    let outcome = create_from_scm(scm, exe);
    unsafe { CloseServiceHandle(scm) };
    outcome
}

fn create_from_scm(scm: SC_HANDLE, exe: &Path) -> io::Result<SC_HANDLE> {
    let name = wide(SERVICE_NAME);
    let display = wide(SERVICE_NAME);
    let binary = wide(&format!("\"{}\" service", exe.display()));
    let handle = unsafe {
        CreateServiceW(
            scm,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            binary.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
        )
    };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

/// Restart after 1 s, three times, reset after 60 s, and fire on any failure exit, not only
/// on a crash (SERVICE_CONFIG_FAILURE_ACTIONS and SERVICE_CONFIG_FAILURE_ACTIONS_FLAG).
fn set_failure_actions(svc: SC_HANDLE) -> io::Result<()> {
    let mut actions = [SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: FAILURE_DELAY_MS,
    }; 3];
    let raw = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: FAILURE_RESET_S,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: 1,
    };
    if unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            std::ptr::from_ref(&raw).cast(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            std::ptr::from_ref(&flag).cast(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The service DACL (R33) from [`SDDL_SERVICE`].
fn set_service_dacl(svc: SC_HANDLE) -> io::Result<()> {
    let sd = sddl_to_sd(SDDL_SERVICE)?;
    let _keep = SdDrop(sd);
    if unsafe { SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Safe Mode (R36): the service may run in safe mode with and without network.
fn write_safe_mode_keys() -> io::Result<()> {
    for profile in ["Minimal", "Network"] {
        write_safe_mode_key(profile)?;
    }
    Ok(())
}

fn write_safe_mode_key(profile: &str) -> io::Result<()> {
    let path = wide(&format!(
        r"SYSTEM\CurrentControlSet\Control\SafeBoot\{profile}\{SERVICE_NAME}"
    ));
    let mut key: HKEY = null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            null::<SECURITY_ATTRIBUTES>(),
            &mut key,
            null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let value = b"Service\0";
    let rc = unsafe { RegSetValueExW(key, null(), 0, REG_SZ, value.as_ptr(), value.len() as u32) };
    unsafe { RegCloseKey(key) };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

fn delete_safe_mode_keys() {
    for profile in ["Minimal", "Network"] {
        let path = wide(&format!(
            r"SYSTEM\CurrentControlSet\Control\SafeBoot\{profile}\{SERVICE_NAME}"
        ));
        let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, path.as_ptr()) };
        if rc != ERROR_SUCCESS && rc != 2 {
            // 2 = ERROR_FILE_NOT_FOUND: already gone.
            eprintln!(
                "lockdownd: cannot delete the SafeBoot\\{profile}\\{SERVICE_NAME} key ({rc})"
            );
        }
    }
}

/// The SYSTEM watchdog tasks (R36): `<name> Watchdog` every minute and `<name> Boot` at startup.
fn create_watchdog_tasks(exe: &Path) -> io::Result<()> {
    let run = format!("\"{}\" ensure", exe.display());
    create_task(
        &format!("{SERVICE_NAME} Watchdog"),
        &["/SC", "MINUTE", "/MO", "1"],
        &run,
    )?;
    create_task(&format!("{SERVICE_NAME} Boot"), &["/SC", "ONSTART"], &run)?;
    Ok(())
}

fn create_task(task: &str, schedule: &[&str], run: &str) -> io::Result<()> {
    let out = std::process::Command::new("schtasks.exe")
        .args(["/Create", "/F", "/RU", "SYSTEM"])
        .args(schedule)
        .args(["/TN", task, "/TR", run, "/RL", "HIGHEST"])
        .output()
        .map_err(|e| io::Error::other(format!("cannot run schtasks.exe: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    Err(io::Error::other(format!(
        "schtasks.exe /TN {task} failed: {}",
        text.trim()
    )))
}

fn delete_watchdog_tasks() {
    for task in [
        format!("{SERVICE_NAME} Watchdog"),
        format!("{SERVICE_NAME} Boot"),
    ] {
        let _ = std::process::Command::new("schtasks.exe")
            .args(["/Delete", "/F", "/TN", &task])
            .output();
    }
}

/// Start the service; an already running service counts as done (a repeated install).
fn start_service(svc: SC_HANDLE) -> io::Result<()> {
    if unsafe { StartServiceW(svc, 0, null()) } == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

/// Stop and delete the service. A stop is allowed now, because the pipe said not locked
/// (R22). The task's service DACL gives admins no stop or delete right, so the object's
/// owner (the installing admin) first rewrites the DACL when the direct path is denied.
fn stop_and_delete_service() {
    let Ok(scm) = open_scm(SC_MANAGER_CONNECT) else {
        eprintln!("lockdownd uninstall: cannot open the service manager");
        return;
    };
    let name = wide(SERVICE_NAME);
    let mut svc = open_for_removal(scm, &name);
    if svc.is_null() && relax_service_dacl(scm, &name) {
        svc = open_for_removal(scm, &name);
    }
    unsafe { CloseServiceHandle(scm) };
    if svc.is_null() {
        eprintln!("lockdownd uninstall: cannot open the service {SERVICE_NAME}");
        return;
    }
    let mut status = service_status_zeroed();
    if unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) } == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
            eprintln!("lockdownd uninstall: cannot stop the service: {err}");
        }
    }
    wait_service_stopped(svc);
    if unsafe { DeleteService(svc) } == 0 {
        eprintln!(
            "lockdownd uninstall: cannot delete the service: {}",
            io::Error::last_os_error()
        );
    }
    unsafe { CloseServiceHandle(svc) };
}

fn open_for_removal(scm: SC_HANDLE, name: &[u16]) -> SC_HANDLE {
    unsafe {
        OpenServiceW(
            scm,
            name.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE,
        )
    }
}

/// Give administrators full rights on the service for the uninstall. The installed DACL
/// (R33) grants nobody the stop or delete right, so the uninstaller, an administrator,
/// takes the object over: it enables SeTakeOwnershipPrivilege, becomes the owner, and then
/// rewrites the DACL. Nothing else can undo the protection, which is the point of the DACL.
fn relax_service_dacl(scm: SC_HANDLE, name: &[u16]) -> bool {
    if enable_privilege("SeTakeOwnershipPrivilege").is_err() {
        eprintln!("lockdownd uninstall: cannot enable SeTakeOwnershipPrivilege");
        return false;
    }
    // Step 1: become the owner (the privilege stands in for the missing WRITE_OWNER right).
    let sd = match sddl_to_sd("O:BAD:(A;;GA;;;BA)(A;;GA;;;SY)") {
        Ok(sd) => sd,
        Err(_) => return false,
    };
    let _keep = SdDrop(sd);
    let svc = unsafe { OpenServiceW(scm, name.as_ptr(), WRITE_OWNER) };
    if svc.is_null() {
        eprintln!(
            "lockdownd uninstall: cannot open the service for the ownership change: {}",
            io::Error::last_os_error()
        );
        return false;
    }
    let ok = unsafe { SetServiceObjectSecurity(svc, OWNER_SECURITY_INFORMATION, sd) };
    if ok == 0 {
        eprintln!(
            "lockdownd uninstall: cannot take the service's ownership: {}",
            io::Error::last_os_error()
        );
    }
    unsafe { CloseServiceHandle(svc) };
    if ok == 0 {
        return false;
    }
    // Step 2: the owner may now rewrite the DACL.
    let relaxed = match sddl_to_sd("D:(A;;GA;;;BA)(A;;GA;;;SY)") {
        Ok(sd) => sd,
        Err(_) => return false,
    };
    let _keep = SdDrop(relaxed);
    let svc = unsafe { OpenServiceW(scm, name.as_ptr(), WRITE_DAC | READ_CONTROL) };
    if svc.is_null() {
        eprintln!(
            "lockdownd uninstall: cannot open the owned service for the DACL change: {}",
            io::Error::last_os_error()
        );
        return false;
    }
    let ok = unsafe { SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, relaxed) };
    if ok == 0 {
        eprintln!(
            "lockdownd uninstall: cannot open the service's DACL: {}",
            io::Error::last_os_error()
        );
    }
    unsafe { CloseServiceHandle(svc) };
    ok != 0
}

/// Enable one privilege on this process's token; the uninstaller needs
/// SeTakeOwnershipPrivilege to take the locked-down service object over (RT6W-01: the
/// service enables SeDebugPrivilege at start, so a kill reaches a process whose user set
/// an empty DACL on it).
pub(crate) fn enable_privilege(name: &str) -> io::Result<()> {
    let mut token: windows_sys::Win32::Foundation::HANDLE = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let close = HandleClose(token);
    let name_w = wide(name);
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    if unsafe { LookupPrivilegeValueW(null(), name_w.as_ptr(), &mut luid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let state = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    if unsafe { AdjustTokenPrivileges(token, 0, &state, 0, null_mut(), null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // AdjustTokenPrivileges succeeds even when the privilege was not assigned; the follow-up
    // error tells the truth.
    if unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
        return Err(io::Error::other(format!("the token does not have {name}")));
    }
    drop(close);
    Ok(())
}

struct HandleClose(windows_sys::Win32::Foundation::HANDLE);

impl Drop for HandleClose {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn wait_service_stopped(svc: SC_HANDLE) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut status = service_status_zeroed();
        if unsafe { QueryServiceStatus(svc, &mut status) } == 0
            || status.dwCurrentState == SERVICE_STOPPED
        {
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn service_status_zeroed() -> SERVICE_STATUS {
    SERVICE_STATUS {
        dwServiceType: 0,
        dwCurrentState: 0,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    }
}

// ---------------------------------------------------------------- file ACLs

/// The data directory DACL (R35); the service re-applies it at every start.
pub(super) fn set_dir_acl(dir: &Path) -> io::Result<()> {
    set_path_acl(dir, SDDL_DATA_DIR)
}

/// The SYSTEM-only key DACL on a key file the service just wrote (R35). The store writes a
/// new key to a temp file and renames it over the key (service finding 6), and the renamed
/// file keeps the temp file's DACL, so the temp file gets this DACL before the rename.
pub(super) fn set_key_acl(key: &Path) -> io::Result<()> {
    set_path_acl(key, SDDL_KEY)
}

/// An empty key file with the SYSTEM-only DACL; the service fills it on first start.
fn prepare_key_file(key: &Path) -> io::Result<()> {
    if !key.exists() {
        std::fs::write(key, [])?;
    }
    set_path_acl(key, SDDL_KEY)
}

/// Convert one SDDL string; the descriptor is freed when the guard drops.
fn sddl_to_sd(sddl: &str) -> io::Result<PSECURITY_DESCRIPTOR> {
    let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sd)
}

struct SdDrop(PSECURITY_DESCRIPTOR);

impl Drop for SdDrop {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// Set a protected DACL on a file or directory from `sddl` (R35).
fn set_path_acl(path: &Path, sddl: &str) -> io::Result<()> {
    let sd = sddl_to_sd(sddl)?;
    let _keep = SdDrop(sd);
    let mut present: windows_sys::core::BOOL = 0;
    let mut defaulted: windows_sys::core::BOOL = 0;
    let mut dacl: *mut windows_sys::Win32::Security::ACL = null_mut();
    if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || dacl.is_null() {
        return Err(io::Error::other("the SDDL string carried no DACL"));
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            info,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

// ---------------------------------------------------------------- pipe client

/// Read the per-boot token; the uninstaller and the uninstall-check need it (R35).
fn read_token() -> Result<String, String> {
    let path = token_path();
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let token = text.trim().to_string();
    if token.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(token)
}

/// One line may not be longer than 1 MiB (R34).
const MAX_LINE: usize = 1024 * 1024;

/// A minimal client of the UI pipe for the installer's own requests.
struct PipeClient {
    write: std::fs::File,
    reader: io::BufReader<std::fs::File>,
}

impl PipeClient {
    /// Open the pipe (retrying while every instance is busy), say hello with the token.
    fn connect(token: &str) -> Result<PipeClient, String> {
        let file = open_pipe().map_err(|e| e.to_string())?;
        let reader = io::BufReader::new(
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
        match client.read_reply()? {
            Response::Ok => Ok(client),
            other => Err(format!("the service refused hello: {other:?}")),
        }
    }

    /// Send one request line, read one reply line.
    fn call(&mut self, request: &Request) -> Result<Response, String> {
        let line = ipc::encode(request);
        self.send(&line)?;
        self.read_reply()
    }

    fn send(&mut self, line: &str) -> Result<(), String> {
        self.write
            .write_all(line.as_bytes())
            .and_then(|()| self.write.flush())
            .map_err(|e| format!("the pipe write failed: {e}"))
    }

    fn read_reply(&mut self) -> Result<Response, String> {
        let mut bytes = Vec::new();
        let mut one = [0u8; 1];
        loop {
            let n = self
                .reader
                .read(&mut one)
                .map_err(|e| format!("the pipe read failed: {e}"))?;
            if n == 0 {
                return Err("the service closed the connection".to_string());
            }
            if one[0] == b'\n' {
                break;
            }
            bytes.push(one[0]);
            if bytes.len() > MAX_LINE {
                return Err("the reply is longer than 1 MiB".to_string());
            }
        }
        let text = String::from_utf8(bytes).map_err(|_| "the reply is not UTF-8".to_string())?;
        ipc::decode(&text).map_err(|e| format!("bad reply: {e}"))
    }
}

/// Open `ipc::WINDOWS_PIPE` for reading and writing; retry while the server is busy.
fn open_pipe() -> io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle as _;

    let name: Vec<u16> = ipc::WINDOWS_PIPE.encode_utf16().chain([0]).collect();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null::<SECURITY_ATTRIBUTES>(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            let mode = PIPE_READMODE_BYTE;
            if unsafe { SetNamedPipeHandleState(handle, &mode, null(), null()) } == 0 {
                let err = io::Error::last_os_error();
                unsafe { CloseHandle(handle) };
                return Err(err);
            }
            return Ok(unsafe { std::fs::File::from_raw_handle(handle) });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        return Err(err);
    }
}

/// `String` as a NUL-terminated UTF-16 buffer.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r35_data_dir_key_sddl_convert() {
        assert!(
            sddl_to_sd(SDDL_DATA_DIR).is_ok(),
            "the data dir SDDL converts"
        );
        assert!(sddl_to_sd(SDDL_KEY).is_ok(), "the key file SDDL converts");
    }

    #[test]
    fn r33_service_sddl_convert() {
        assert!(
            sddl_to_sd(SDDL_SERVICE).is_ok(),
            "the service SDDL converts"
        );
    }

    #[test]
    fn r35_bad_sddl_fails() {
        assert!(
            sddl_to_sd("not an sddl string").is_err(),
            "junk SDDL is refused"
        );
    }

    #[test]
    fn rt5w01_in_program_files() {
        let pf = ["C:\\Program Files".to_string()];
        let lockx = ["C:\\Program Files\\LockdownX".to_string()];
        let exe = r"C:\Program Files\Lockdown\lockdownd.exe";

        // Inside the folder, and letter case does not matter.
        assert!(in_program_files(exe, &pf));
        assert!(in_program_files(
            r"c:\program files\LOCKDOWN\lockdownd.exe",
            &pf
        ));
        // Forward slashes are treated as backslashes.
        assert!(in_program_files(
            "C:/Program Files/Lockdown/lockdownd.exe",
            &pf
        ));

        // The boundary (RT5W-01): the lookalike neighbour "C:\Program FilesX" without a
        // separator after the prefix never matches, and neither does a sibling folder.
        assert!(!in_program_files(r"C:\Program FilesX\lockdownd.exe", &pf));
        assert!(!in_program_files(exe, &lockx));
        // The deeper folder holds its own exe, never the sibling's.
        assert!(in_program_files(
            r"C:\Program Files\LockdownX\lockdownd.exe",
            &lockx
        ));

        // An unset list (empty) holds nothing to install into: refuse.
        assert!(!in_program_files(exe, &[]));
    }
}
