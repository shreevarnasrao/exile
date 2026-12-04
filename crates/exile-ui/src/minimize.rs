//! R12 addendum (22 Nov 2026): the Minimize block action, done on the user's desktop.
//!
//! The Windows service runs in session 0 and cannot see or touch the user's windows. It
//! answers the desktop part's window report with the pids to minimize; this module minimizes
//! their windows and names the pids it found no window for, so the service closes those
//! (no window means close, R12).

/// One visible top-level window that no other window owns.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopWindow<H> {
    pub handle: H,
    /// The process that owns the window.
    pub pid: u32,
    /// A Store app's frame (class `ApplicationFrameWindow`) belongs to ApplicationFrameHost;
    /// these are the processes of the windows inside it, the app itself among them.
    pub inner: Vec<u32>,
    /// The window is minimized already.
    pub iconic: bool,
}

/// The windows to minimize for `pids` (each once, none that is minimized already), and the
/// pids that own no window at all, in the order asked. A Store app's frame counts as the
/// window of each process inside it.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn plan<H: Copy + PartialEq>(windows: &[TopWindow<H>], pids: &[u32]) -> (Vec<H>, Vec<u32>) {
    let mut handles: Vec<H> = Vec::new();
    let mut failed = Vec::new();
    for &pid in pids {
        let mut found = false;
        for w in windows {
            if w.pid != pid && !w.inner.contains(&pid) {
                continue;
            }
            found = true;
            if !w.iconic && !handles.contains(&w.handle) {
                handles.push(w.handle);
            }
        }
        if !found {
            failed.push(pid);
        }
    }
    (handles, failed)
}

/// Minimize every window of `pids` on this desktop; the answer is the pids with no window.
#[cfg(windows)]
pub fn minimize_pids(pids: &[u32]) -> Vec<u32> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_FORCEMINIMIZE};
    if pids.is_empty() {
        return Vec::new();
    }
    let (handles, failed) = plan(&win::top_windows(), pids);
    for hwnd in handles {
        // SW_FORCEMINIMIZE: Windows' minimize for another process's window; it does not wait
        // on the window's thread, so a hung app cannot stall the report loop.
        // SAFETY: hwnd came from EnumWindows just now; a window closed since is a no-op.
        unsafe { ShowWindow(hwnd, SW_FORCEMINIMIZE) };
    }
    failed
}

#[cfg(windows)]
mod win {
    use super::TopWindow;
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumChildWindows, EnumWindows, GetClassNameW, GetWindow, GetWindowThreadProcessId,
        IsIconic, IsWindowVisible, GW_OWNER,
    };

    /// The visible top-level windows no other window owns, as `desktop_window_pids` counts
    /// them, with the processes inside each Store app frame.
    pub fn top_windows() -> Vec<TopWindow<HWND>> {
        unsafe extern "system" fn child(hwnd: HWND, lp: LPARAM) -> i32 {
            // SAFETY: lp is the list passed through EnumChildWindows below, alive for the call.
            let inner = unsafe { &mut *(lp as *mut Vec<u32>) };
            let mut pid = 0u32;
            // SAFETY: hwnd comes from EnumChildWindows.
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            if pid != 0 && !inner.contains(&pid) {
                inner.push(pid);
            }
            1
        }
        unsafe extern "system" fn each(hwnd: HWND, lp: LPARAM) -> i32 {
            // SAFETY: lp is the list passed to EnumWindows below, alive for the whole call.
            let list = unsafe { &mut *(lp as *mut Vec<TopWindow<HWND>>) };
            // SAFETY: hwnd comes from EnumWindows.
            let shown =
                unsafe { IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() };
            if !shown {
                return 1;
            }
            let mut pid = 0u32;
            // SAFETY: pid receives the window's process id.
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            let mut inner: Vec<u32> = Vec::new();
            let mut class = [0u16; 64];
            // SAFETY: class holds 64 units.
            let n = unsafe { GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32) };
            if n > 0 && String::from_utf16_lossy(&class[..n as usize]) == "ApplicationFrameWindow" {
                // SAFETY: the callback only uses `inner`, which outlives this call.
                unsafe { EnumChildWindows(hwnd, Some(child), &mut inner as *mut _ as LPARAM) };
            }
            // SAFETY: hwnd comes from EnumWindows.
            let iconic = unsafe { IsIconic(hwnd) != 0 };
            list.push(TopWindow {
                handle: hwnd,
                pid,
                inner,
                iconic,
            });
            1
        }
        let mut list: Vec<TopWindow<HWND>> = Vec::new();
        // SAFETY: the callback only uses the list, which outlives this call.
        unsafe { EnumWindows(Some(each), &mut list as *mut _ as LPARAM) };
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(handle: u32, pid: u32, inner: &[u32], iconic: bool) -> TopWindow<u32> {
        TopWindow {
            handle,
            pid,
            inner: inner.to_vec(),
            iconic,
        }
    }

    /// Every window of an asked pid is minimized; other apps' windows are left alone.
    #[test]
    fn minimizes_every_window_of_the_pid_only() {
        let windows = [
            w(1, 10, &[], false),
            w(2, 10, &[], false),
            w(3, 20, &[], false),
        ];
        assert_eq!(plan(&windows, &[10]), (vec![1, 2], vec![]));
    }

    /// A pid with no window is reported back, so the service closes it (R12).
    #[test]
    fn a_pid_with_no_window_fails() {
        let windows = [w(1, 10, &[], false)];
        assert_eq!(plan(&windows, &[10, 30]), (vec![1], vec![30]));
        assert_eq!(plan::<u32>(&[], &[30]), (vec![], vec![30]));
    }

    /// A window that is minimized already is not touched again, and its pid did not fail:
    /// the service asks every second while the block runs.
    #[test]
    fn a_minimized_window_is_left_and_counts() {
        let windows = [w(1, 10, &[], true)];
        assert_eq!(plan(&windows, &[10]), (vec![], vec![]));
    }

    /// A Store app's frame belongs to ApplicationFrameHost; the app inside it is minimized by
    /// minimizing the frame, once even when two asked pids live in it.
    #[test]
    fn a_store_app_is_minimized_through_its_frame() {
        let windows = [w(5, 900, &[41, 42], false), w(6, 900, &[], false)];
        assert_eq!(plan(&windows, &[41, 42]), (vec![5], vec![]));
    }
}
