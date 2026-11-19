//! What each OS layer gives the engine. The engine (src/engine.rs) makes no OS calls.

use lockdown_core::{Os, ProcessInfo};

#[allow(dead_code)] // used by the engine (T19)
pub trait Platform {
    fn os(&self) -> Os;
    /// Every process. `sha256` is cached by (path, size, modified time) so a snapshot stays cheap (R38).
    /// Windows: Toolhelp32 + QueryFullProcessImageNameW + PE version info + session id + visible top window.
    /// Linux: /proc/<pid>/exe, status (PPid, Uid), cmdline; session = 1 when uid >= 1000 else 0.
    fn snapshot(&mut self) -> Vec<ProcessInfo>;
    /// RTF5: arg files are needed only while a block can act; when false, snapshot()
    /// leaves every `arg_files` empty and reads no cwd for them (R38).
    fn set_arg_files(&mut self, _on: bool) {}
    /// Minimize every visible top-level window of `pid`. False when it has none (the engine then kills).
    fn minimize(&mut self, pid: u32) -> bool;
    /// Stop the process. Windows TerminateProcess; Linux SIGKILL.
    fn kill(&mut self, pid: u32) -> bool;
    /// Milliseconds since boot, including sleep and hibernate (Windows GetTickCount64 / QueryInterruptTime;
    /// Linux CLOCK_BOOTTIME). Not the PC clock (R24).
    fn mono_ms(&self) -> i64;
    /// Changes on every real restart, not on sleep or hibernate or Fast Startup resume (R8).
    /// Windows: HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters\BootId.
    /// Linux: /proc/sys/kernel/random/boot_id.
    fn boot_id(&self) -> String;
    /// SHA-256 of Chrome binaries installed on this machine (R44).
    fn chrome_hashes(&mut self) -> Vec<String>;
}
