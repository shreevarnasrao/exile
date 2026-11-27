//! Plain data shared by every crate. Field names are part of the state and IPC format: do not rename.

use serde::{Deserialize, Serialize};

/// Unix milliseconds, UTC.
pub type Millis = i64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    Windows,
    Linux,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    Allow,
    Block,
}

/// One app on a list (R43).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEntry {
    /// Full exe path as seen when added.
    pub path: String,
    /// File name, for example `code.exe`.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Lower-case hex SHA-256 of the file when added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// File size in bytes when added (RTF8): the service hashes a named file only when
    /// its size equals a blocked entry's size, since equal hashes need equal sizes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Windows: the publisher of the file when added, the full subject of a valid
    /// Authenticode signer whose root is in the machine store (R43 addendum, 27 Nov 2026).
    /// Absent for an unsigned file, on Linux, and in entries saved before that day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppList {
    pub id: String,
    pub name: String,
    pub kind: ListKind,
    pub apps: Vec<AppEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockAction {
    Minimize,
    Close,
}

/// Global settings (R10 to R14). Loosening is refused while locked (R22).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub use_24h: bool,
    pub block_task_manager: bool,
    pub block_settings: bool,
    pub action: BlockAction,
    pub notify_block_start: bool,
    pub notify_break_start: bool,
    pub notify_break_end: bool,
    pub notify_block_end: bool,
    /// Chrome installs the owner allowed in the settings window (R28). Exact paths.
    pub chrome_allowed: Vec<AppEntry>,
    /// When false, Lockdown does not enforce. It can only be set false while not locked.
    pub protection_on: bool,
    /// Show a notice when Lockdown closes or minimizes an app (Micromanager parity).
    #[serde(default = "default_true")]
    pub notify_app_blocked: bool,
}

fn default_true() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            use_24h: false,
            block_task_manager: true,
            block_settings: true,
            action: BlockAction::Close,
            notify_block_start: true,
            notify_break_start: true,
            notify_break_end: true,
            notify_block_end: true,
            chrome_allowed: Vec::new(),
            protection_on: true,
            notify_app_blocked: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum Repeat {
    Daily {
        until: Millis,
    },
    /// Weekdays on IST days. 0 = Monday ... 6 = Sunday.
    Weekdays {
        days: Vec<u8>,
        until: Millis,
    },
}

/// Pomodoro breaks (R9): `work_min` of enforcement, then `break_min` without, from the occurrence start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Breaks {
    pub work_min: u32,
    pub break_min: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum EndRule {
    /// Ends at `end` trusted time (R7, R16).
    At { end: Millis },
    /// Ends when the boot id differs from `boot_id` (R8). Sleep keeps the boot id.
    UntilRestart { boot_id: String },
}

/// A saved block (R16, R21, R31). Saved schedules are fixed (R18).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    pub id: String,
    pub list_id: String,
    pub start: Millis,
    pub end: EndRule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<Repeat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaks: Option<Breaks>,
    /// Test mode (R31): 5 to 10 minutes, can be cancelled, does not lock settings.
    #[serde(default)]
    pub test_mode: bool,
    /// Set when a test-mode block is cancelled.
    #[serde(default)]
    pub cancelled: bool,
    /// Allowance (Micromanager parity): minutes of free time the owner may spend during each
    /// occurrence, in pieces, by asking for it. Fixed with the schedule (R18). Not with breaks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance_min: Option<u32>,
    /// The one line the owner wrote for the block ("What will you do?"), shown on Status and
    /// in the notices. Words only: it never changes what is blocked. Old state has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intention: Option<String>,
}

/// The start of the id of the Health check's test block (lockdown-ui `selfcheck`).
pub const SELF_CHECK_ID_PREFIX: &str = "check-";

impl Schedule {
    /// The Health check's own test block: it blocks only the check's test app, so the rules
    /// that hold during every block (Task Manager, Settings, Chrome) do not start with it.
    /// Only a test block counts, and a test block can be ended at any time anyway.
    pub fn is_self_check(&self) -> bool {
        self.test_mode && self.id.starts_with(SELF_CHECK_ID_PREFIX)
    }
}

/// The allowance spent in one occurrence of a schedule with `allowance_min`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowanceUse {
    pub schedule_id: String,
    /// Start of the occurrence this use belongs to; a new occurrence starts at 0 again.
    pub occurrence_start: Millis,
    /// Allowance already used, in ms, not counting a running piece.
    pub used_ms: u64,
    /// Trusted time when the running piece started, or None when no piece runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running_since: Option<Millis>,
}

/// An existing regular file named on a process's command line, resolved to an absolute
/// path by the platform; block side only. `sha256` is set only for files of at most
/// 32 MiB, hashed through the platform's SHA cache (R43).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgFile {
    /// Absolute path of the file, as the platform resolved it.
    pub path: String,
    /// SHA-256 of the file bytes when it is small enough (32 MiB at most); `None` for a
    /// bigger file, or when the platform could not hash it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Everything the service persists (R35). `generation` grows by one on every save.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub generation: u64,
    pub settings: Settings,
    pub lists: Vec<AppList>,
    pub schedules: Vec<Schedule>,
    /// Apps seen in the last session, newest first, at most 50 (R3).
    pub recent: Vec<AppEntry>,
    /// Last trusted instant seen, so a reboot never moves time back (R27).
    pub last_trusted: Option<Millis>,
    /// Allowance spent per schedule occurrence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowance_use: Vec<AllowanceUse>,
}

/// The stock Windows folder. Only a fallback: the service reads the real folder once
/// (`GetSystemWindowsDirectoryW`, then `%SystemRoot%`) and passes it in `PolicyInput`, so a
/// Windows installed on another drive or folder is still recognised (R45). Tests and callers
/// with no platform at hand use this value.
pub const DEFAULT_WINDOWS_DIR: &str = "C:\\Windows";

/// The session id a platform reports when it could not read the session of a process. Such a
/// process is not enforceable: the policy skips it and the engine neither acts on it nor
/// records it (R45 addendum, 21 Nov 2026).
pub const SESSION_UNKNOWN: u32 = u32::MAX;

/// One running process, as the platform layer reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub path: String,
    pub name: String,
    pub original_filename: Option<String>,
    pub product_name: Option<String>,
    pub sha256: Option<String>,
    /// Windows session id, or 1 on Linux for a process of a human user (uid >= 1000), 0 otherwise.
    /// [`SESSION_UNKNOWN`] when the platform could not read it.
    pub session: u32,
    pub has_window: bool,
    /// Linux: true when the user who runs the process cannot write the file. Windows: unused.
    pub file_user_writable: bool,
    /// Windows: true when the file has a valid Authenticode signature whose chain ends in a
    /// Microsoft root. The platform checks only the files a rule needs it for (OneDrive's
    /// FileCoAuth.exe, R1 addendum 22 Nov 2026); false for every other file and on Linux.
    #[serde(default)]
    pub microsoft_signed: bool,
    /// Windows: the publisher of a USER-WRITABLE running file, read like
    /// [`AppEntry::signer`] (R43 addendum, 27 Nov 2026); `None` for every other file and on
    /// Linux.
    #[serde(default)]
    pub signer: Option<String>,
    pub cmdline: Vec<String>,
    /// Existing regular files named on the command line (RTF5), resolved to absolute
    /// paths by the platform; block side only.
    pub arg_files: Vec<ArgFile>,
    /// RTF9: the arg-file scan hit a bound; the block side treats the process as blocked.
    #[serde(default)]
    pub arg_overflow: bool,
}
