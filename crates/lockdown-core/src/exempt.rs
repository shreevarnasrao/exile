//! System processes that are never blocked (R45). Admin and kill tools are NOT here.

use crate::model::{Os, ProcessInfo};

/// `install_dir` is Lockdown's own install folder; its files are exempt.
pub fn is_system_exempt(p: &ProcessInfo, os: Os, install_dir: &str) -> bool {
    let _ = (p, os, install_dir);
    todo!("T06")
}

/// Task Manager and kill tools that `block_task_manager` covers (R10).
pub fn is_task_manager(p: &ProcessInfo, os: Os) -> bool {
    let _ = (p, os);
    todo!("T06")
}

/// The system settings app that `block_settings` covers (R11).
pub fn is_settings_app(p: &ProcessInfo, os: Os) -> bool {
    let _ = (p, os);
    todo!("T06")
}
