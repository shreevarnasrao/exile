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

/// True when this Chrome process is an install the owner allowed in settings (exact path
/// match). RT5W-06: when the running file is user-writable, the allow entry must carry the
/// file's SHA-256 and it must equal the process's (the R43 rule); a missing hash on either
/// side never matches (fail closed). A non-writable path needs no hash.
pub fn chrome_is_allowed(p: &ProcessInfo, allowed: &[AppEntry], os: Os) -> bool {
    allowed.iter().any(|e| {
        let path_matches = match os {
            Os::Windows => windows_path_key(&e.path) == windows_path_key(&p.path),
            Os::Linux => e.path == p.path,
        };
        path_matches && (!p.file_user_writable || sha_eq(&e.sha256, &p.sha256))
    })
}

/// SHA-256 compare (R43): both sides hold a value, and they match case-insensitively.
fn sha_eq(entry: &Option<String>, found: &Option<String>) -> bool {
    match (entry, found) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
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
