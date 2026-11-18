//! App matching (R30, R43).

use crate::model::{AppEntry, Os, ProcessInfo};

/// On Windows paths compare after replacing `/` with `\` and lower-casing; on Linux exactly.
fn path_eq(a: &str, b: &str, os: Os) -> bool {
    match os {
        Os::Windows => norm_windows(a) == norm_windows(b),
        Os::Linux => a == b,
    }
}

fn norm_windows(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

fn ci_eq(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn sha_eq(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => ci_eq(x, y),
        _ => false,
    }
}

/// The folder part of a file path, separators normalized, trailing separators trimmed.
/// `None` when the path has no folder (a bare name or a bare drive/root).
fn folder_of(path: &str, os: Os) -> Option<String> {
    let sep = match os {
        Os::Windows => '\\',
        Os::Linux => '/',
    };
    let t: String = match os {
        Os::Windows => norm_windows(path).trim_end_matches(sep).to_string(),
        Os::Linux => path.trim_end_matches(sep).to_string(),
    };
    if t.is_empty() {
        return Some(String::new()); // "/" on Linux is its own folder
    }
    let idx = t.rfind(sep)?;
    Some(if idx == 0 {
        sep.to_string()
    } else {
        t[..idx].to_string()
    })
}

/// Every PE name stored on the entry (when `Some`) equals the process's, case-insensitive.
fn entry_pe_names_match(entry: &AppEntry, p: &ProcessInfo) -> bool {
    if let Some(of) = &entry.original_filename {
        match &p.original_filename {
            Some(x) if ci_eq(of, x) => {}
            _ => return false,
        }
    }
    if let Some(pn) = &entry.product_name {
        match &p.product_name {
            Some(x) if ci_eq(pn, x) => {}
            _ => return false,
        }
    }
    true
}

/// A blocklist pair value: `Some`, non-empty on both sides, and equal case-insensitive.
fn pe_pair_eq(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => !x.is_empty() && !y.is_empty() && ci_eq(x, y),
        _ => false,
    }
}

/// R30 helper rule: the process runs from the entry's folder or a subfolder of it,
/// and that folder is not shared. The entry's own exe always goes through rule (a).
/// RT1-01: the attacker owns the folder they installed into, so a helper whose own
/// file the user can write is never grouped; there only the exact entry allows.
fn helper_matches(entry: &AppEntry, p: &ProcessInfo, os: Os) -> bool {
    if p.file_user_writable {
        return false;
    }
    if path_eq(&entry.path, &p.path, os) {
        return false;
    }
    let Some(folder) = folder_of(&entry.path, os) else {
        return false;
    };
    if folder.is_empty() || is_shared_folder(&folder, os) {
        return false;
    }
    let Some(p_dir) = folder_of(&p.path, os) else {
        return false;
    };
    if p_dir == folder {
        return true;
    }
    let mut prefix = folder;
    if !prefix.ends_with('\\') && !prefix.ends_with('/') {
        prefix.push(match os {
            Os::Windows => '\\',
            Os::Linux => '/',
        });
    }
    p_dir.starts_with(&prefix)
}

/// True when an allowlist entry allows this process (R43; R30 helpers in a private folder).
pub fn allow_entry_matches(entry: &AppEntry, p: &ProcessInfo, os: Os) -> bool {
    if path_eq(&entry.path, &p.path, os) {
        // RT1-11: when the running file is user-writable, the stored SHA-256 must equal the
        // process's SHA-256 on both systems. A missing hash on either side means no match
        // (fail closed); `sha_eq` is false unless both sides hold one.
        if p.file_user_writable && !sha_eq(&entry.sha256, &p.sha256) {
            return false;
        }
        // Not user-writable keeps today's rule: PE names on Windows, the path alone on Linux.
        return match os {
            Os::Windows => entry_pe_names_match(entry, p),
            Os::Linux => true,
        };
    }
    helper_matches(entry, p, os)
}

/// True when a blocklist entry blocks this process (R43).
pub fn block_entry_matches(entry: &AppEntry, p: &ProcessInfo, os: Os) -> bool {
    if path_eq(&entry.path, &p.path, os) {
        return true;
    }
    if sha_eq(&entry.sha256, &p.sha256) {
        return true;
    }
    if pe_pair_eq(&entry.original_filename, &p.original_filename)
        && pe_pair_eq(&entry.product_name, &p.product_name)
    {
        return true;
    }
    match os {
        Os::Windows => ci_eq(&entry.name, &p.name),
        Os::Linux => entry.name == p.name,
    }
}

/// True when `dir` is a shared folder where only exact paths match (see DECISIONS.md).
pub fn is_shared_folder(dir: &str, os: Os) -> bool {
    match os {
        Os::Windows => is_shared_folder_windows(dir),
        Os::Linux => is_shared_folder_linux(dir),
    }
}

fn is_shared_folder_windows(dir: &str) -> bool {
    let t = norm_windows(dir);
    let t = t.trim_end_matches('\\');
    if t.is_empty() || (!t.contains('\\') && t.ends_with(':')) {
        return true; // a drive root like `C:\`
    }
    let windows = "c:\\windows";
    if t.strip_prefix(windows)
        .is_some_and(|r| r.is_empty() || r.starts_with('\\'))
    {
        return true; // `C:\Windows` and every folder under it
    }
    if matches!(
        t,
        "c:\\program files" | "c:\\program files (x86)" | "c:\\programdata"
    ) {
        return true;
    }
    let Some(rest) = t.strip_prefix("c:\\users\\") else {
        return false;
    };
    match rest.find('\\') {
        None => true, // `C:\Users\<u>`
        Some(i) => matches!(
            &rest[i + 1..],
            "downloads"
                | "desktop"
                | "documents"
                | "appdata\\local"
                | "appdata\\roaming"
                | "appdata\\local\\programs"
                | "appdata\\local\\temp"
        ),
    }
}

fn is_shared_folder_linux(dir: &str) -> bool {
    const EXACT: [&str; 11] = [
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        "/usr/lib",
        "/usr/libexec",
        "/usr/games",
        "/opt",
        "/tmp",
        "/snap/bin",
    ];
    let t = dir.trim_end_matches('/');
    if t.is_empty() {
        return true; // "/"
    }
    if EXACT.contains(&t) {
        return true;
    }
    let Some(rest) = t.strip_prefix("/home/") else {
        return false;
    };
    match rest.find('/') {
        None => true, // /home/<u>
        Some(i) => matches!(&rest[i + 1..], "Downloads" | "Desktop" | ".local/bin"),
    }
}
