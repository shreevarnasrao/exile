//! Chrome detection (R28, R29, R44).

use crate::model::{AppEntry, Os, ProcessInfo};

/// True when the process is Google Chrome in any form: installed, renamed, portable, any profile.
/// `known_hashes` are SHA-256 values of Chrome binaries the service found on disk.
pub fn is_chrome(p: &ProcessInfo, known_hashes: &[String], os: Os) -> bool {
    let by_name = match os {
        Os::Windows => {
            p.product_name
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("Google Chrome"))
                || p.original_filename
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("chrome.exe"))
                || p.name.eq_ignore_ascii_case("chrome.exe")
        }
        Os::Linux => p.name == "chrome" || p.name.starts_with("google-chrome"),
    };
    by_name || hash_is_known(p, known_hashes)
}

/// True when this Chrome process is an install the owner allowed in settings (exact path match).
pub fn chrome_is_allowed(p: &ProcessInfo, allowed: &[AppEntry], os: Os) -> bool {
    match os {
        Os::Windows => {
            let key = windows_path_key(&p.path);
            allowed.iter().any(|e| windows_path_key(&e.path) == key)
        }
        Os::Linux => allowed.iter().any(|e| e.path == p.path),
    }
}

/// The running file matches one of the installed Chrome binaries the service found (R44).
fn hash_is_known(p: &ProcessInfo, known_hashes: &[String]) -> bool {
    match p.sha256.as_deref() {
        Some(found) if !found.is_empty() => known_hashes
            .iter()
            .any(|known| !known.is_empty() && known.eq_ignore_ascii_case(found)),
        _ => false,
    }
}

/// A Windows path key: `/` and `\` are the same separator, and letter case does not matter.
fn windows_path_key(path: &str) -> String {
    path.replace('/', "\\").to_ascii_lowercase()
}
