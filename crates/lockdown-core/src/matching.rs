//! App matching (R30, R43).

use crate::model::{AppEntry, Os, ProcessInfo};

/// True when an allowlist entry allows this process (R43, R30 helpers in a private folder).
pub fn allow_entry_matches(entry: &AppEntry, p: &ProcessInfo, os: Os) -> bool {
    let _ = (entry, p, os);
    todo!("T04")
}

/// True when a blocklist entry blocks this process (R43).
pub fn block_entry_matches(entry: &AppEntry, p: &ProcessInfo, os: Os) -> bool {
    let _ = (entry, p, os);
    todo!("T04")
}

/// True when `dir` is a shared folder where only exact paths match (see DECISIONS.md).
pub fn is_shared_folder(dir: &str, os: Os) -> bool {
    let _ = (dir, os);
    todo!("T04")
}
