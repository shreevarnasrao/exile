//! What each OS layer gives the engine. The engine (src/engine.rs) makes no OS calls.

use lockdown_core::{Os, ProcessInfo};

#[allow(dead_code)] // used by the engine (T19)
pub trait Platform {
    fn os(&self) -> Os;
    /// Every process. `sha256` is cached by (path, size, modified time) so a snapshot stays cheap (R38).
    /// Windows: Toolhelp32 + QueryFullProcessImageNameW + PE version info + session id + visible top window.
    /// Linux: /proc/<pid>/exe, status (PPid, Uid), cmdline; session = 1 when uid >= 1000 else 0.
    fn snapshot(&mut self) -> Vec<ProcessInfo>;
    /// RTF5/RTF8: arg files are read only while a block can act. A named file is hashed
    /// only when its size is in `hash_sizes` (the sizes of the enforcing block entries
    /// that carry a SHA-256); `hash_any` set means some such entry has no known size,
    /// so every named file of at most 32 MiB is hashed as before.
    fn set_arg_files(&mut self, _on: bool, _hash_sizes: &[u64], _hash_any: bool) {}
    /// Minimize every visible top-level window of `pid`. False when it has none (the engine then kills).
    fn minimize(&mut self, pid: u32) -> bool;
    /// Stop the process. Windows TerminateProcess; Linux SIGKILL.
    fn kill(&mut self, pid: u32) -> bool;
    /// Milliseconds since boot, including sleep and hibernate (Windows GetTickCount64 / QueryInterruptTime;
    /// Linux CLOCK_BOOTTIME). Not the PC clock (R24).
    fn mono_ms(&self) -> i64;
    /// Milliseconds the machine has been awake, for the offline lower bound (R26, R27 addendum).
    /// It never counts sleep or hibernate and a normal user cannot set or speed it, so it never
    /// runs ahead of the real time. Windows QueryUnbiasedInterruptTime; Linux CLOCK_MONOTONIC.
    fn awake_ms(&self) -> i64;
    /// Changes on every real restart, not on sleep or hibernate or Fast Startup resume (R8).
    /// Windows: HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters\BootId.
    /// Linux: /proc/sys/kernel/random/boot_id.
    fn boot_id(&self) -> String;
    /// SHA-256 of Chrome binaries installed on this machine (R44).
    fn chrome_hashes(&mut self) -> Vec<String>;
    /// The real Windows folder (R45 and the shared-folder rule): Windows reads it once with
    /// `GetSystemWindowsDirectoryW`, then `%SystemRoot%`. Linux has none and keeps the default,
    /// which the core never reads there.
    fn windows_dir(&self) -> String {
        lockdown_core::model::DEFAULT_WINDOWS_DIR.to_string()
    }
}
