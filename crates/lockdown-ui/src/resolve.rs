//! Find an app by a bare name, so a user can type `notepad` or `chrome` on the Lists tab.
//! The search: App Paths in the registry (Windows), then each PATH folder, then System32
//! (Windows). It returns the first file that exists; it decides nothing about blocking.

use std::path::{Path, PathBuf};

/// The file names to try for `name`: `notepad` tries `notepad.exe` on Windows.
fn candidates(name: &str) -> Vec<String> {
    let mut v = vec![name.to_string()];
    if cfg!(windows) && Path::new(name).extension().is_none() {
        v.insert(0, format!("{name}.exe"));
    }
    v
}

/// The first existing file named `name` in `dirs`, in order.
pub fn find_in(name: &str, dirs: &[PathBuf]) -> Option<String> {
    for file in candidates(name) {
        for d in dirs {
            let p = d.join(&file);
            if p.is_file() {
                return Some(p.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// The full path of `name`, or `None` when no search place holds it.
pub fn find_exe(name: &str) -> Option<String> {
    #[cfg(windows)]
    for file in candidates(name) {
        if let Some(p) = app_paths(&file) {
            if Path::new(&p).is_file() {
                return Some(p);
            }
        }
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        dirs.push(PathBuf::from(&root).join("System32"));
        dirs.push(PathBuf::from(root));
    }
    find_in(name, &dirs)
}

/// The default value of `App Paths\<file>`, under HKCU first, then HKLM.
#[cfg(windows)]
fn app_paths(file: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };
    let key: Vec<u16> = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{file}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let mut buf = vec![0u16; 1024];
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: the key is NUL-terminated; buf holds len bytes; a null value name reads the
        // default value.
        let rc = unsafe {
            RegGetValueW(
                root,
                key.as_ptr(),
                std::ptr::null(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc == 0 {
            let n = (len as usize / 2).min(buf.len());
            let s = String::from_utf16_lossy(&buf[..n]);
            let s = s
                .trim_end_matches('\0')
                .trim()
                .trim_matches('"')
                .to_string();
            if !s.is_empty() {
                return Some(expand_env(&s));
            }
        }
    }
    None
}

/// `%SystemRoot%\x.exe` and the like: each `%NAME%` becomes its value when it has one.
#[cfg(windows)]
fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('%') {
            Some(b) => {
                let var = &after[..b];
                match std::env::var(var) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => {
                        out.push('%');
                        out.push_str(var);
                        out.push('%');
                    }
                }
                rest = &after[b + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_first_folder_that_holds_the_file() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let file = if cfg!(windows) { "tool.exe" } else { "tool" };
        std::fs::write(b.path().join(file), b"x").unwrap();
        let dirs = vec![a.path().to_path_buf(), b.path().to_path_buf()];
        let got = find_in("tool", &dirs).expect("found");
        assert!(got.ends_with(file));
        assert!(got.starts_with(&*b.path().to_string_lossy()));
        assert_eq!(find_in("missing", &dirs), None);
    }

    #[test]
    fn a_folder_with_the_name_is_not_a_file() {
        let a = tempfile::tempdir().unwrap();
        std::fs::create_dir(a.path().join("tool")).unwrap();
        std::fs::create_dir(a.path().join("tool.exe")).unwrap();
        assert_eq!(find_in("tool", &[a.path().to_path_buf()]), None);
    }
}
