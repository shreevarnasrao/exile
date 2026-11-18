//! Chrome detection (R28, R29, R44).

use crate::model::{AppEntry, Os, ProcessInfo};

/// True when the process is Google Chrome in any form: installed, renamed, portable, any profile.
/// `known_hashes` are SHA-256 values of Chrome binaries the service found on disk.
pub fn is_chrome(p: &ProcessInfo, known_hashes: &[String], os: Os) -> bool {
    let _ = (p, known_hashes, os);
    todo!("T05")
}

/// True when this Chrome process is an install the owner allowed in settings (exact path match).
pub fn chrome_is_allowed(p: &ProcessInfo, allowed: &[AppEntry], os: Os) -> bool {
    let _ = (p, allowed, os);
    todo!("T05")
}
