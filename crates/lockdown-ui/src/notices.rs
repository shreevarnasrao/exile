//! R14: the notices. The service runs with no desktop window, so it only answers `Status`;
//! the UI diffs each new status against the last one and shows the notice. A notice goes out as
//! an OS notification and as a line in the Status tab. A switch off means no line of that kind;
//! enforcement never changes (R14).

use lockdown_core::ipc::Status;
use lockdown_core::model::{Settings, State};

/// The name a block shows as: the list of the schedule behind the id, the list of the id
/// itself, or the raw id when nothing matches. The Status tab uses it for the active row too.
pub fn label(state: &State, id: &str) -> String {
    let from_schedule = state
        .schedules
        .iter()
        .find(|s| s.id == id)
        .map(|s| s.list_id.as_str());
    for w in [from_schedule, Some(id)].into_iter().flatten() {
        if let Some(list) = state.lists.iter().find(|l| l.id == w) {
            return list.name.clone();
        }
    }
    id.to_string()
}

/// The notice lines of one poll (R14), in the order block start, block end, break start,
/// break end. Pure: no window, no OS call, so a test can name every line.
pub fn notices(prev: &Status, next: &Status, settings: &Settings) -> Vec<String> {
    let mut out = Vec::new();
    if settings.notify_block_start {
        for id in next
            .enforcing_ids
            .iter()
            .filter(|id| !prev.enforcing_ids.contains(id))
        {
            let words = next
                .state
                .schedules
                .iter()
                .find(|s| s.id == *id)
                .and_then(|s| s.intention.as_deref())
                .map_or_else(String::new, |i| format!(" · {i}"));
            out.push(format!("Block started: {}{words}", label(&next.state, id)));
        }
    }
    if settings.notify_block_end {
        for id in prev
            .enforcing_ids
            .iter()
            .filter(|id| !next.enforcing_ids.contains(id))
        {
            out.push(format!("Block ended: {}", label(&next.state, id)));
        }
    }
    if settings.notify_break_start {
        for id in next
            .in_break_ids
            .iter()
            .filter(|id| !prev.in_break_ids.contains(id))
        {
            out.push(format!("Break started: {}", label(&next.state, id)));
        }
    }
    if settings.notify_break_end {
        for id in prev
            .in_break_ids
            .iter()
            .filter(|id| !next.in_break_ids.contains(id))
        {
            out.push(format!("Break ended: {}", label(&next.state, id)));
        }
    }
    // The allowance pieces: a start and an end each give one line with the block start and
    // end switches, since a piece is a pause of the block.
    for a in &next.allowance {
        let was = prev
            .allowance
            .iter()
            .find(|p| p.schedule_id == a.schedule_id)
            .is_some_and(|p| p.running);
        if a.running && !was && settings.notify_break_start {
            out.push(format!(
                "Allowance started: {}",
                label(&next.state, &a.schedule_id)
            ));
        }
        if !a.running && was && settings.notify_break_end {
            out.push(format!(
                "Allowance ended: {}",
                label(&next.state, &a.schedule_id)
            ));
        }
    }
    // Notify when an app is blocked: one line per new row of the recent blocked apps. A row
    // is new when the last poll did not hold it (same name, path and time).
    // "Chrome blocked · 22 min left · Write the report": the time left and the intention of
    // the block that holds, so the notice says why and for how long. Helpers of Windows
    // itself that the user never opened give no line.
    if settings.notify_app_blocked {
        let tail = crate::focus::notice_tail(next);
        let mut seen: Vec<String> = Vec::new();
        for b in next
            .recent_blocked
            .iter()
            .filter(|b| !prev.recent_blocked.contains(b))
            .filter(|b| !crate::focus::is_system_noise(&b.name, &b.path))
        {
            let name = crate::vm::app_label(&b.name);
            if !seen.contains(&name) {
                out.push(format!("{name} blocked{tail}"));
                seen.push(name);
            }
        }
    }
    out
}

/// True when this process shows the OS notifications. The `--background` process starts
/// at sign-in and an open window polls too; each would show the same notice. The first
/// process that claims the name keeps it until it ends; a failed claim shows notices (a
/// double notice beats none).
#[cfg(windows)]
pub fn claim_os_notices() -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = "Local\\LockdownNotices"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: the name is NUL-terminated; null attributes give the default security. The
    // handle stays open for the life of the process on purpose: it is the claim.
    let h = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if h.is_null() {
        return true;
    }
    // SAFETY: GetLastError reads this thread's last error, set by CreateMutexW.
    let first = unsafe { GetLastError() != ERROR_ALREADY_EXISTS };
    if first {
        register_app_id();
    }
    first
}

/// The app id the notifications carry, so Windows names them "Lockdown" with the padlock
/// instead of the host that shows them.
#[cfg(windows)]
const APP_ID: &str = "Lockdown.App";

/// Register [`APP_ID`] for this user: its display name and its icon, a PNG the window
/// writes from its own bytes. Best effort: a failure leaves the notices working, only
/// under a plainer name.
#[cfg(windows)]
fn register_app_id() {
    use windows_sys::Win32::System::Registry::{RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
    let Some(dir) =
        std::env::var_os("LOCALAPPDATA").map(|d| std::path::PathBuf::from(d).join("Lockdown"))
    else {
        return;
    };
    let icon = dir.join("lockdown-notice.png");
    if std::fs::create_dir_all(&dir).is_err()
        || std::fs::write(&icon, include_bytes!("../ui/assets/lockdown-icon.png")).is_err()
    {
        return;
    }
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
    let key = wide(&format!("Software\\Classes\\AppUserModelId\\{APP_ID}"));
    for (name, value) in [
        ("DisplayName", "Lockdown".to_string()),
        ("IconUri", icon.to_string_lossy().into_owned()),
    ] {
        let name = wide(name);
        let data = wide(&value);
        // SAFETY: every string is NUL-terminated UTF-16 that lives across the call; the
        // byte count covers the data with its NUL, as REG_SZ wants.
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            );
        }
    }
}

/// On Linux the claim is an abstract socket name per user: the kernel frees it when the
/// process ends, so a crash never leaves a stale claim. A failed bind for any other reason
/// shows notices (a double notice beats none).
#[cfg(target_os = "linux")]
pub fn claim_os_notices() -> bool {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{SocketAddr, UnixListener};
    // The owner of /proc/self is this process's user.
    let Ok(uid) = std::fs::metadata("/proc/self").map(|m| m.uid()) else {
        return true;
    };
    let Ok(addr) = SocketAddr::from_abstract_name(format!("lockdown-notices-{uid}")) else {
        return true;
    };
    match UnixListener::bind_addr(&addr) {
        Ok(listener) => {
            // Held for the life of the process on purpose: it is the claim.
            std::mem::forget(listener);
            true
        }
        Err(e) => e.kind() != std::io::ErrorKind::AddrInUse,
    }
}

/// Elsewhere the one UI process shows the notices.
#[cfg(not(any(windows, target_os = "linux")))]
pub fn claim_os_notices() -> bool {
    true
}

/// One OS notification, fire and forget on its own thread: `show` can block on the desktop
/// daemon and the poll must not. A headless system answers an error that is dropped on
/// purpose; the Status tab always shows the line (R14).
pub fn show_os_notice(body: &str) {
    let body = body.to_string();
    std::thread::spawn(move || {
        let mut n = notify_rust::Notification::new();
        n.summary("Lockdown").body(&body);
        #[cfg(windows)]
        n.app_id(APP_ID);
        let _ = n.show();
    });
}

/// The first claim on Linux wins; a second one in the same user loses.
#[cfg(all(test, target_os = "linux"))]
mod claim_tests {
    #[test]
    fn ux_one_notifier_per_user_on_linux() {
        assert!(super::claim_os_notices(), "the first claim wins");
        assert!(!super::claim_os_notices(), "a second claim loses");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockdown_core::model::{AppList, EndRule, ListKind, Schedule};

    /// A status with one list `Coding` and one schedule `s1` on it, and the given sets.
    fn status(enforcing: &[&str], in_break: &[&str]) -> Status {
        Status {
            state: State {
                lists: vec![AppList {
                    id: "l1".into(),
                    name: "Coding".into(),
                    kind: ListKind::Allow,
                    apps: Vec::new(),
                }],
                schedules: vec![Schedule {
                    id: "s1".into(),
                    list_id: "l1".into(),
                    start: 1_000,
                    end: EndRule::At { end: 61_000 },
                    repeat: None,
                    breaks: None,
                    test_mode: false,
                    cancelled: false,
                    allowance_min: None,
                    intention: None,
                }],
                ..State::default()
            },
            trusted_now: Some(1_000),
            locked: false,
            enforcing_ids: enforcing.iter().map(|s| s.to_string()).collect(),
            in_break_ids: in_break.iter().map(|s| s.to_string()).collect(),
            time_ok: true,
            tampered: false,
            allowance: Vec::new(),
            recent_blocked: Vec::new(),
        }
    }

    fn switches(
        block_start: bool,
        break_start: bool,
        break_end: bool,
        block_end: bool,
    ) -> Settings {
        Settings {
            notify_block_start: block_start,
            notify_break_start: break_start,
            notify_break_end: break_end,
            notify_block_end: block_end,
            ..Settings::default()
        }
    }

    #[test]
    fn r14_notices_from_status_diff() {
        let idle = status(&[], &[]);
        let on = switches(true, true, true, true);
        // An unchanged status gives no line.
        assert!(notices(&idle, &idle, &on).is_empty());
        // A block that starts names its list.
        let running = status(&["s1"], &[]);
        assert_eq!(
            notices(&idle, &running, &on),
            vec!["Block started: Coding".to_string()]
        );
        // The switch off: no line, enforcement goes on (R14).
        assert!(notices(&idle, &running, &switches(false, true, true, true)).is_empty());
        // A break that starts inside the block shows its own line, and its own switch (R14).
        let paused = status(&["s1"], &["s1"]);
        assert_eq!(
            notices(&running, &paused, &on),
            vec!["Break started: Coding".to_string()]
        );
        assert!(notices(&running, &paused, &switches(true, false, true, true)).is_empty());
        // The break ends: the block enforces again (R14).
        assert_eq!(
            notices(&paused, &running, &on),
            vec!["Break ended: Coding".to_string()]
        );
        assert!(notices(&paused, &running, &switches(true, true, false, true)).is_empty());
        // The block ends (R14).
        assert_eq!(
            notices(&running, &idle, &on),
            vec!["Block ended: Coding".to_string()]
        );
        assert!(notices(&running, &idle, &switches(true, true, true, false)).is_empty());
        // A block with no list behind it names the raw id, in the order of the status.
        let two = status(&["zz", "s1"], &[]);
        assert_eq!(
            notices(&idle, &two, &on),
            vec![
                "Block started: zz".to_string(),
                "Block started: Coding".to_string()
            ]
        );
    }
}
