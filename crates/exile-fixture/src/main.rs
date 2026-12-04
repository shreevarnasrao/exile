//! exile-fixture: a plain test app for Exile (R1, R2, R12, R29, R30).
//!
//! Modes:
//! - `exile-fixture window [title]` opens one visible window and waits for it.
//! - `exile-fixture nowindow` stays alive with no window.
//! - `exile-fixture spawn N` starts N children of itself in `nowindow` mode and waits.
//!
//! Every mode prints its pid on the first stdout line and flushes. Every mode exits
//! by itself after 10 minutes, so a failed test leaves nothing running.

use std::io::Write as _;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

const EXIT_AFTER: Duration = Duration::from_secs(10 * 60);

fn main() {
    print_pid();
    let args: Vec<String> = std::env::args().collect();
    let mode = args
        .get(1)
        .map(std::string::String::as_str)
        .unwrap_or("nowindow");
    let title = args.get(2).map(|t| t.as_str()).unwrap_or("exile-fixture");
    match mode {
        "window" => window(title),
        "nowindow" => sleep(EXIT_AFTER),
        "spawn" => {
            let n: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
            spawn_children(n);
        }
        other => {
            eprintln!("unknown mode {other:?}; use window, nowindow or spawn");
            std::process::exit(2);
        }
    }
}

fn print_pid() {
    // The first stdout line is always the pid; flush so a test can read it at once.
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", std::process::id());
    let _ = out.flush();
}

fn spawn_children(n: u32) {
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("cannot find my own exe: {e}");
            std::process::exit(1);
        }
    };
    let mut children = Vec::new();
    for _ in 0..n {
        match Command::new(&exe).arg("nowindow").spawn() {
            Ok(child) => children.push(child),
            Err(e) => eprintln!("spawn failed: {e}"),
        }
    }
    for mut child in children {
        let _ = child.wait();
    }
}

#[cfg(windows)]
fn window(title: &str) {
    win::window(title);
}

#[cfg(not(windows))]
fn window(title: &str) {
    let _ = title;
    println!("no window on linux");
    let _ = std::io::stdout().flush();
    sleep(EXIT_AFTER);
}

#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, EndPaint, GetStockObject, UpdateWindow, PAINTSTRUCT, WHITE_BRUSH,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, PostQuitMessage,
        RegisterClassW, SetTimer, ShowWindow, TranslateMessage, CW_USEDEFAULT, MSG, SW_SHOW,
        WM_DESTROY, WM_PAINT, WM_TIMER, WNDCLASSW, WS_OVERLAPPEDWINDOW,
    };

    const CLASS_NAME: &[u16] = &[
        b'l' as u16,
        b'd' as u16,
        b'_' as u16,
        b'f' as u16,
        b'i' as u16,
        b'x' as u16,
        b't' as u16,
        b'u' as u16,
        b'r' as u16,
        b'e' as u16,
        0,
    ];
    const EXIT_TIMER_ID: usize = 1;

    pub fn window(title: &str) {
        let title_buf: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let hinstance = GetModuleHandleW(std::ptr::null());
            if hinstance.is_null() {
                eprintln!("GetModuleHandleW failed");
                std::process::exit(1);
            }
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: GetStockObject(WHITE_BRUSH),
                lpszMenuName: std::ptr::null(),
                lpszClassName: CLASS_NAME.as_ptr(),
            };
            if RegisterClassW(&wc) == 0 {
                eprintln!("RegisterClassW failed");
                std::process::exit(1);
            }
            let hwnd: HWND = CreateWindowExW(
                0,
                CLASS_NAME.as_ptr(),
                title_buf.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                480,
                320,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinstance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                eprintln!("CreateWindowExW failed");
                std::process::exit(1);
            }
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            // A failed test must leave nothing running: 10 minutes, then quit.
            SetTimer(hwnd, EXIT_TIMER_ID, 10 * 60 * 1000, None);
            let mut msg: std::mem::MaybeUninit<MSG> = std::mem::MaybeUninit::zeroed();
            loop {
                let r = GetMessageW(msg.as_mut_ptr(), std::ptr::null_mut(), 0, 0);
                if r <= 0 {
                    break;
                }
                let m = msg.assume_init_mut();
                TranslateMessage(m);
                DispatchMessageW(m);
            }
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if !hdc.is_null() {
                    EndPaint(hwnd, &ps);
                }
                0
            }
            WM_TIMER | WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}
