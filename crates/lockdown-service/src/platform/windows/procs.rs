//! T13: `WinPlatform` implements `super::super::api::Platform`.
//!
//! Snapshot (R12, R30, R43, R44, R45): Toolhelp32 for pid, ppid and name;
//! `QueryFullProcessImageNameW` for the path; PE names from the file version
//! resource; SHA-256 of the file. PE names and SHA-256 are cached by
//! (path, size, last write time) so a warm snapshot stays cheap (R38).

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::windows::ffi::OsStringExt;
use std::time::UNIX_EPOCH;

use lockdown_core::{Os, ProcessInfo};
use sha2::{Digest, Sha256};

use super::super::api::Platform;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FALSE, TRUE,
    INVALID_HANDLE_VALUE, HWND, LPARAM,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetWindowLongPtrW, GetWindowTextLengthW,
    GetWindowThreadProcessId, IsWindowVisible, ShowWindow, GWL_EXSTYLE, SW_MINIMIZE,
    WS_EX_TOOLWINDOW,
};

/// PE names and SHA-256 for one file, from a blizzard of version-resource reads.
#[derive(Clone, Debug, Default)]
struct FileNames {
    original_filename: Option<String>,
    product_name: Option<String>,
    sha256: Option<String>,
}

pub struct WinPlatform {
    name_cache: HashMap<(String, u64, u64), FileNames>,
}

impl Default for WinPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl WinPlatform {
    pub fn new() -> Self {
        WinPlatform {
            name_cache: HashMap::new(),
        }
    }

    /// PE names and SHA-256 for `path`, cached by (path, size, last write time).
    fn file_names(&mut self, path: &str) -> FileNames {
        let (size, mtime) = match fs::metadata(path) {
            Ok(m) => (
                m.len(),
                m.modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0),
            ),
            Err(_) => return FileNames::default(),
        };
        let key = (path.to_lowercase(), size, mtime);
        if let Some(v) = self.name_cache.get(&key) {
            return v.clone();
        }
        let value = FileNames {
            original_filename: pe_string(path, "OriginalFilename"),
            product_name: pe_string(path, "ProductName"),
            sha256: file_sha256(path),
        };
        // Guard the cache so a long session with moving files cannot grow it forever.
        if self.name_cache.len() >= 20_000 {
            self.name_cache.clear();
        }
        self.name_cache.insert(key, value.clone());
        value
    }
}

impl Platform for WinPlatform {
    fn os(&self) -> Os {
        Os::Windows
    }

    fn snapshot(&mut self) -> Vec<ProcessInfo> {
        // Pass 1: pid, ppid and name for every process (R30).
        let mut raw: Vec<(u32, u32, String)> = Vec::new();
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if unsafe { Process32FirstW(snap, &mut entry) } != FALSE {
                loop {
                    raw.push((
                        entry.th32ProcessID,
                        entry.th32ParentProcessID,
                        u16_to_string(&entry.szExeFile),
                    ));
                    if unsafe { Process32NextW(snap, &mut entry) } == FALSE {
                        break;
                    }
                }
            }
            unsafe { CloseHandle(snap) };
        }

        // Pass 2: path, session, PE names and SHA-256 for each process.
        let mut list: Vec<ProcessInfo> = raw
            .iter()
            .map(|(pid, ppid, name)| {
                let path = process_path(*pid).unwrap_or_default();
                let session = process_session(*pid);
                ProcessInfo {
                    pid: *pid,
                    ppid: *ppid,
                    path: path.clone(),
                    name: name.clone(),
                    original_filename: None,
                    product_name: None,
                    sha256: None,
                    session,
                    has_window: false,
                    file_user_writable: false,
                    cmdline: Vec::new(),
                }
            })
            .collect();
        let names: Vec<FileNames> = list
            .iter()
            .map(|p| {
                if p.path.is_empty() {
                    FileNames::default()
                } else {
                    self.file_names(&p.path)
                }
            })
            .collect();
        for (p, n) in list.iter_mut().zip(names) {
            p.original_filename = n.original_filename;
            p.product_name = n.product_name;
            p.sha256 = n.sha256;
        }

        // Pass 3: which process owns a visible top-level window (R30).
        let mut idx: HashMap<u32, usize> = HashMap::new();
        for (i, p) in list.iter().enumerate() {
            idx.entry(p.pid).or_insert(i);
        }
        let mut ctx = TopWinCtx { wins: Vec::new() };
        let ctx_ptr = &mut ctx as *mut TopWinCtx;
        unsafe { EnumWindows(Some(collect_top_windows), ctx_ptr as LPARAM) };
        for (hwnd, pid) in ctx.wins {
            // A window of ApplicationFrameHost.exe stands for a real app (R30): take the child window's pid.
            let owner = match idx.get(&pid).and_then(|&i| list.get(i)) {
                Some(p) if is_frame_host_name(&p.name) => {
                    let mut child = ChildWinCtx {
                        frame_pid: pid,
                        found: None,
                    };
                    unsafe {
                        EnumChildWindows(
                            hwnd,
                            Some(find_child_pid),
                            &mut child as *mut ChildWinCtx as LPARAM,
                        )
                    };
                    child.found
                }
                _ => Some(pid),
            };
            if let Some(owner) = owner {
                if let Some(&i) = idx.get(&owner) {
                    list[i].has_window = true;
                }
            }
        }

        list
    }

    fn minimize(&mut self, pid: u32) -> bool {
        let mut ctx = MinCtx { pid, count: 0 };
        let ctx_ptr = &mut ctx as *mut MinCtx;
        unsafe { EnumWindows(Some(minimize_windows), ctx_ptr as LPARAM) };
        ctx.count > 0
    }

    fn kill(&mut self, pid: u32) -> bool {
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, FALSE, pid) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let ok = unsafe { TerminateProcess(handle, 1) } != FALSE;
        unsafe { CloseHandle(handle) };
        ok
    }

    fn mono_ms(&self) -> i64 {
        (unsafe { GetTickCount64() }) as i64
    }

    fn boot_id(&self) -> String {
        let subkey = wide_string(
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
        );
        let value = wide_string("BootId");
        let mut data: u32 = 0;
        let mut size: u32 = 4;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                std::ptr::addr_of_mut!(data).cast(),
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS {
            data.to_string()
        } else {
            String::new()
        }
    }

    fn chrome_hashes(&mut self) -> Vec<String> {
        let roots = [
            std::env::var("ProgramFiles").ok(),
            std::env::var("ProgramFiles(x86)").ok(),
            std::env::var("LOCALAPPDATA").ok(),
        ];
        let mut out: Vec<String> = Vec::new();
        for root in roots.iter().flatten() {
            let path = format!("{}\\Google\\Chrome\\Application\\chrome.exe", root);
            if let Some(hash) = self.file_names(&path).sha256 {
                if !out.contains(&hash) {
                    out.push(hash);
                }
            }
        }
        out
    }
}

fn wide_string(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn u16_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len])
        .to_string_lossy()
        .into_owned()
}

fn is_frame_host_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("applicationframehost.exe")
}

/// Full image path of `pid`, from `QueryFullProcessImageNameW`.
fn process_path(pid: u32) -> Option<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut size = 512usize;
    let out = loop {
        if size > 32_768 {
            break None;
        }
        let mut buf = vec![0u16; size];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        } != FALSE;
        if ok {
            buf.truncate(len as usize);
            break Some(u16_to_string(&buf));
        }
        // Windows asked for room (the path is long); grow and read again.
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            break None;
        }
        size *= 4;
    };
    unsafe { CloseHandle(handle) };
    out
}

fn process_session(pid: u32) -> u32 {
    let mut session: u32 = 0;
    unsafe { ProcessIdToSessionId(pid, &mut session) };
    session
}

/// One PE version-string value, for example `OriginalFilename`.
fn pe_string(path: &str, field: &str) -> Option<String> {
    let wpath = wide_string(path);
    let mut handle: u32 = 0;
    let size = unsafe { GetFileVersionInfoSizeW(wpath.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }
    // u16 backing keeps the buffer 2-byte aligned for the version structs.
    let mut data = vec![0u16; (size as usize + 1) / 2];
    if unsafe { GetFileVersionInfoW(wpath.as_ptr(), 0, size, data.as_mut_ptr().cast()) } == FALSE {
        return None;
    }
    let query = wide_string("\\VarFileInfo\\Translation");
    let mut buf: *mut u8 = data.as_ptr().cast_mut().cast();
    let mut blen: u32 = 0;
    let ok = unsafe {
        VerQueryValueW(
            data.as_ptr().cast(),
            query.as_ptr(),
            &mut buf.cast(),
            &mut blen,
        )
    } != FALSE;
    if !ok || buf.is_null() || blen < 4 {
        return None;
    }
    let lang_cp = unsafe { std::slice::from_raw_parts(buf.cast::<u16>(), 2) };
    let sub = wide_string(&format!(
        "\\StringFileInfo\\{:04x}{:04x}\\{}",
        lang_cp[0], lang_cp[1], field
    ));
    let mut buf: *mut u8 = data.as_ptr().cast_mut().cast();
    let mut blen: u32 = 0;
    let ok = unsafe {
        VerQueryValueW(
            data.as_ptr().cast(),
            sub.as_ptr(),
            &mut buf.cast(),
            &mut blen,
        )
    } != FALSE;
    if !ok || buf.is_null() || blen == 0 {
        return None;
    }
    // A null-terminated UTF-16 string inside the version block.
    let mut len = 0usize;
    unsafe {
        while *(buf.cast::<u16>().add(len)) != 0 {
            len += 1;
        }
    }
    let wide = unsafe { std::slice::from_raw_parts(buf.cast::<u16>(), len) };
    Some(OsString::from_wide(wide).to_string_lossy().into_owned())
}

fn file_sha256(path: &str) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect(),
    )
}

struct TopWinCtx {
    wins: Vec<(HWND, u32)>,
}

/// Visible top-level windows only: skip empty titles and tool windows.
unsafe extern "system" fn collect_top_windows(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &mut *(lparam as *mut TopWinCtx);
    if IsWindowVisible(hwnd) == FALSE {
        return TRUE;
    }
    if GetWindowTextLengthW(hwnd) == 0 {
        return TRUE;
    }
    if GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_TOOLWINDOW as isize != 0 {
        return TRUE;
    }
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != 0 {
        ctx.wins.push((hwnd, pid));
    }
    TRUE
}

/// When the pid differs, the child window names the real process behind the host frame.
struct ChildWinCtx {
    frame_pid: u32,
    found: Option<u32>,
}

unsafe extern "system" fn find_child_pid(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &mut *(lparam as *mut ChildWinCtx);
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != 0 && pid != ctx.frame_pid {
        ctx.found = Some(pid);
        return FALSE;
    }
    TRUE
}

struct MinCtx {
    pid: u32,
    count: u32,
}

unsafe extern "system" fn minimize_windows(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &mut *(lparam as *mut MinCtx);
    if IsWindowVisible(hwnd) == FALSE {
        return TRUE;
    }
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid == ctx.pid {
        ShowWindow(hwnd, SW_MINIMIZE);
        ctx.count += 1;
    }
    TRUE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own_entry(platform: &mut WinPlatform) -> ProcessInfo {
        let exe = std::env::current_exe().expect("current_exe works in tests");
        let exe = exe.to_string_lossy().to_string();
        platform
            .snapshot()
            .into_iter()
            .find(|p| p.path.eq_ignore_ascii_case(&exe))
            .expect("the test process is in the snapshot")
    }

    #[test]
    fn r30_snapshot_contains_test_process() {
        let mut platform = WinPlatform::new();
        let me = own_entry(&mut platform);
        assert!(me.pid > 0, "pid is set");
        assert!(me.ppid > 0, "ppid is set");
        assert!(me.session > 0, "the test process runs in a real session");
        assert!(
            !me.path.is_empty(),
            "the image path came from QueryFullProcessImageNameW"
        );
        let snap = WinPlatform::new().snapshot();
        assert!(
            snap.iter().any(|p| p.pid == me.ppid),
            "the parent pid {} is in the snapshot",
            me.ppid
        );
    }

    #[test]
    fn r43_pe_names_of_cmd_exe() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping -n 4 127.0.0.1 > nul"])
            .spawn()
            .expect("can start cmd.exe");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = child.id();
        let mut platform = WinPlatform::new();
        let entry = platform
            .snapshot()
            .into_iter()
            .find(|p| p.pid == pid)
            .expect("cmd.exe child is in the snapshot");
        let orig = entry
            .original_filename
            .expect("cmd.exe has an OriginalFilename");
        assert_eq!(
            orig.to_lowercase(),
            "cmd.exe",
            "OriginalFilename of cmd.exe"
        );
        let prod = entry.product_name.expect("cmd.exe has a ProductName");
        assert!(
            prod.to_lowercase().contains("windows"),
            "ProductName of cmd.exe mentions Windows, got {:?}",
            prod
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn r12_kill_stops_child_ping() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .spawn()
            .expect("can start ping");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut platform = WinPlatform::new();
        assert!(platform.kill(child.id()), "kill returns true");
        let status = child.wait().expect("the child ends after TerminateProcess");
        assert_eq!(
            status.code(),
            Some(1),
            "the exit code is the one we asked for"
        );
    }

    #[test]
    fn r24_mono_ms_grows() {
        let platform = WinPlatform::new();
        let before = platform.mono_ms();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let after = platform.mono_ms();
        assert!(
            after > before,
            "mono_ms moved forward, not from the PC clock"
        );
    }

    #[test]
    fn r8_boot_id_stable() {
        let platform = WinPlatform::new();
        let first = platform.boot_id();
        let second = platform.boot_id();
        assert!(!first.is_empty(), "the BootId registry value was read");
        assert_eq!(first, second, "boot_id is the same on two calls");
        assert!(
            first.parse::<u64>().is_ok(),
            "boot_id is a decimal number, got {:?}",
            first
        );
    }

    #[test]
    fn r38_second_snapshot_is_cached() {
        let mut platform = WinPlatform::new();
        let _ = platform.snapshot();
        let start = std::time::Instant::now();
        let _ = platform.snapshot();
        let elapsed = start.elapsed();
        println!("second snapshot: {} ms", elapsed.as_millis());
        assert!(
            elapsed.as_millis() < 50,
            "a warm snapshot stays cheap, took {} ms",
            elapsed.as_millis()
        );
    }
}

#[cfg(test)]
mod zz_diag {
    use super::*;

    #[test]
    fn diag_pe_steps() {
        let path = "C:\\Windows\\System32\\cmd.exe";
        let wpath = wide_string(path);
        let mut handle: u32 = 0;
        let size = unsafe { GetFileVersionInfoSizeW(wpath.as_ptr(), &mut handle) };
        println!("size={size} gle={}", unsafe { GetLastError() });
        let mut data = vec![0u16; (size as usize + 1) / 2];
        let ok = unsafe { GetFileVersionInfoW(wpath.as_ptr(), 0, size, data.as_mut_ptr().cast()) };
        println!("getinfo ok={ok}");
        {
            let bytes = unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), 64) };
            println!("head={:02x?}", bytes);
        }
        let q = wide_string("\\VarFileInfo\\Translation");
        let mut buf: *mut u8 = data.as_ptr().cast_mut().cast();
        let mut blen: u32 = 0;
        let ok2 = unsafe {
            VerQueryValueW(data.as_ptr().cast(), q.as_ptr(), &mut buf.cast(), &mut blen)
        };
        println!("trans ok={ok2} blen={blen}");
        if ok2 != 0 {
            let t = unsafe { std::slice::from_raw_parts(buf.cast::<u16>(), 2) };
            println!("lang={:04x} cp={:04x}", t[0], t[1]);
            let bytes = unsafe { std::slice::from_raw_parts(buf, 4) };
            println!("raw={:02x?}", bytes);
            for pair in ["{:04x}{:04x}", "{:04x}{:04x}", "{:02x}{:02x}{:02x}{:02x}"] {
                let _ = pair;
            }
            let cands: Vec<String> = vec![
                format!("\\StringFileInfo\\{:04x}{:04x}\\OriginalFilename", t[0], t[1]),
                format!("\\StringFileInfo\\{:08x}\\OriginalFilename", unsafe { (buf as *const u32).read_unaligned() }),
                "\\StringFileInfo\\040904b0\\OriginalFilename".into(),
                "\\StringFileInfo\\040904e4\\OriginalFilename".into(),
            ];
            for sub in cands {
                let subw = wide_string(&sub);
                let mut buf2: *mut u8 = data.as_ptr().cast_mut().cast();
                let mut blen2: u32 = 0;
                let ok3 = unsafe {
                    VerQueryValueW(data.as_ptr().cast(), subw.as_ptr(), &mut buf2.cast(), &mut blen2)
                };
                println!("sub {sub:?} ok={ok3} blen={blen2}");
                if ok3 != 0 {
                    let mut len = 0usize;
                    unsafe { while *(buf2.cast::<u16>().add(len)) != 0 { len += 1; } }
                    let s = unsafe { std::slice::from_raw_parts(buf2.cast::<u16>(), len) };
                    println!("  value={:?}", OsString::from_wide(s));
                }
            }
            // enum roots: \StringFileInfo and \VarFileInfo
            for root in ["\\StringFileInfo", "\\VarFileInfo"] {
                let rw = wide_string(root);
                let mut buf3: *mut u8 = data.as_ptr().cast_mut().cast();
                let mut blen3: u32 = 0;
                let okr = unsafe {
                    VerQueryValueW(data.as_ptr().cast(), rw.as_ptr(), &mut buf3.cast(), &mut blen3)
                };
                println!("root {root:?} ok={okr} blen={blen3}");
                if okr != 0 {
                    let raw = unsafe { std::slice::from_raw_parts(buf3, (blen3 as usize).min(120)) };
                    println!("  raw={:02x?}", raw);
                }
            }
        }
        println!("path_of_self={:?}", process_path(std::process::id()));
        println!("session_of_self={}", process_session(std::process::id()));
        println!("pe_for_cmd_path={:?}", pe_string(path, "OriginalFilename"));
    }
}
