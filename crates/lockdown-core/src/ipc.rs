//! UI <-> service protocol (R34). One JSON object per line, both ways.

use crate::lock::Change;
use crate::model::{AppEntry, Millis, State};
use serde::{Deserialize, Serialize};

pub const PROTOCOL: u32 = 1;
pub const WINDOWS_PIPE: &str = r"\\.\pipe\lockdown";
pub const LINUX_SOCKET: &str = "/run/lockdown/lockdown.sock";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "req")]
pub enum Request {
    Hello {
        protocol: u32,
        token: String,
    },
    GetStatus,
    Change {
        change: Change,
    },
    /// R32: start an allowed app again. Refused if the app is not allowed now.
    RestartApp {
        entry: AppEntry,
    },
    /// R3: apps seen in this session.
    Recent,
    /// Windows: the pids that own a visible top-level window on the user's desktop. The
    /// user-session part of the app sends it every second; the service, in session 0, sees
    /// no user windows itself (allow-list background rule, R45 addendum).
    ReportWindows {
        pids: Vec<u32>,
    },
    /// The Health section of Status: is the window data current. Answered by
    /// `Response::Health`.
    Health,
    /// R40, R47: cancel every block that started less than 5 minutes ago (dev builds only).
    #[cfg(feature = "dev-escape")]
    DevEscape,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    pub trusted_now: Option<Millis>,
    pub locked: bool,
    pub enforcing_ids: Vec<String>,
    pub in_break_ids: Vec<String>,
    pub time_ok: bool,
    /// True when the stored state failed its checks and the engine started from defaults (R35).
    #[serde(default)]
    pub tampered: bool,
    /// One row per enforcing schedule that has an allowance.
    #[serde(default)]
    pub allowance: Vec<AllowanceView>,
    /// The apps Lockdown closed or minimized most recently, newest first, at most 20.
    #[serde(default)]
    pub recent_blocked: Vec<BlockedApp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowanceView {
    pub schedule_id: String,
    pub budget_ms: u64,
    /// Used so far, including a running piece.
    pub used_ms: u64,
    pub running: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedApp {
    pub name: String,
    pub path: String,
    pub at: Millis,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "res")]
pub enum Response {
    Ok,
    // The status is boxed: clippy's large-enum-variant gate forbids a 280-byte variant,
    // and the wire shape stays exactly as it is (Box is serde-transparent).
    Status {
        status: Box<Status>,
    },
    Recent {
        apps: Vec<AppEntry>,
    },
    Error {
        message: String,
    },
    /// `window_reports`: the service takes window data from the desktop (Windows).
    /// `window_report_age_ms`: how old the last report is, `None` before the first.
    Health {
        window_reports: bool,
        window_report_age_ms: Option<i64>,
    },
}

pub fn encode<T: Serialize>(v: &T) -> String {
    let mut s = serde_json::to_string(v).expect("serializable");
    s.push('\n');
    s
}

pub fn decode<'a, T: Deserialize<'a>>(line: &'a str) -> Result<T, serde_json::Error> {
    serde_json::from_str(line.trim_end())
}
