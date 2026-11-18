//! The Backend trait of T16: the UI shows `ipc::Status` and sends `ipc::Request` values; it makes
//! no blocking decision and never calls `lock` here. `PipeBackend` sends them to the service on
//! the local pipe (R34) through lockdown-client. `FakeBackend` keeps the state in memory for the
//! tests and the screenshots: it applies every change with no lock rules.

use std::path::PathBuf;

use lockdown_client::Client;
use lockdown_core::{
    ipc::{Request, Response},
    lock::Change,
    model::{AppList, EndRule, ListKind, Millis, Repeat, Schedule, State},
};
// AppEntry and Settings live in the test helpers only.
#[cfg(test)]
use lockdown_core::model::{AppEntry, Settings};

/// The per-boot token the service wrote for this user (R34). Linux: `/run/lockdown/token`.
/// Windows: `%PROGRAMDATA%\lockdown\token`.
pub fn read_token() -> Result<String, BackendError> {
    let path = if cfg!(windows) {
        match std::env::var_os("PROGRAMDATA") {
            Some(dir) => PathBuf::from(dir).join("lockdown").join("token"),
            None => return Err(BackendError::Pipe("PROGRAMDATA is not set".into())),
        }
    } else {
        PathBuf::from("/run/lockdown/token")
    };
    std::fs::read_to_string(&path)
        .map(|t| t.trim().to_string())
        .map_err(|e| BackendError::Pipe(format!("cannot read {}: {e}", path.display())))
}

#[derive(Debug, PartialEq, Eq)]
pub enum BackendError {
    /// The pipe is down, or the token cannot read.
    Pipe(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendError::Pipe(m) => write!(f, "the pipe is down: {m}"),
        }
    }
}

impl std::error::Error for BackendError {}

pub type BackendCall = Result<Response, BackendError>;

pub trait Backend: std::any::Any {
    fn call(&mut self, req: Request) -> BackendCall;
    /// The downcast for the tests: both backends hold themselves (Any).
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
}

fn now_millis() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as Millis)
        .unwrap_or(0)
}

/// The backend for the pipe to the service (R34). It connects on the first call and drops the
/// client after any failure, so the next call reconnects: a window that opened before the
/// service ran keeps working, one poll every 2 s (R37).
pub struct PipeBackend {
    client: Option<Client>,
}

impl Default for PipeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PipeBackend {
    pub fn new() -> Self {
        Self { client: None }
    }
}

impl Backend for PipeBackend {
    fn call(&mut self, req: Request) -> BackendCall {
        if self.client.is_none() {
            self.client = Some(
                Client::connect(&read_token()?).map_err(|e| BackendError::Pipe(e.to_string()))?,
            );
        }
        let res = match self.client.as_mut() {
            Some(client) => client
                .call(&req)
                .map_err(|e| BackendError::Pipe(e.to_string())),
            None => Err(BackendError::Pipe("not connected".into())),
        };
        if res.is_err() {
            self.client = None;
        }
        res
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

/// The in-memory backend for the tests and the screenshots (`lockdown --fake`).
#[derive(Debug, Default)]
pub struct FakeBackend {
    pub state: State,
    pub sent: Vec<Request>,
    /// The forced flags of the answers (R31, R35): a fake keeps no lock rules, so the tests
    /// set these by hand.
    pub locked: bool,
    pub tampered: bool,
    pub time_ok: bool,
    /// When set, a change is refused like a locked service does (R22), and nothing applies.
    pub refuse_changes: bool,
}

impl FakeBackend {
    /// The changes the fake applied, with no lock rule and no `lock` call.
    fn apply(&mut self, change: Change, now: Option<Millis>) {
        self.state.generation += 1;
        match change {
            Change::CreateList { list } => self.state.lists.push(list),
            Change::UpdateList { list } => {
                if let Some(same) = self.state.lists.iter_mut().find(|l| l.id == list.id) {
                    *same = list;
                }
            }
            Change::DeleteList { id } => self.state.lists.retain(|l| l.id != id),
            Change::AddSchedule { schedule } => self.state.schedules.push(schedule),
            Change::RemoveSchedule { id } => self.state.schedules.retain(|s| s.id != id),
            Change::StartNow {
                list_id,
                minutes,
                id,
            } => {
                let start = now.unwrap_or_else(now_millis);
                self.state.schedules.push(Schedule {
                    id,
                    list_id,
                    start,
                    end: EndRule::At {
                        end: start + i64::from(minutes) * 60_000,
                    },
                    repeat: None,
                    breaks: None,
                    test_mode: false,
                    cancelled: false,
                });
            }
            Change::StartTest {
                list_id,
                minutes,
                id,
            } => {
                let start = now.unwrap_or_else(now_millis);
                self.state.schedules.push(Schedule {
                    id,
                    list_id,
                    start,
                    end: EndRule::At {
                        end: start + i64::from(minutes) * 60_000,
                    },
                    repeat: None,
                    breaks: None,
                    test_mode: true,
                    cancelled: false,
                });
            }
            Change::CancelTest { id } => {
                for s in &mut self.state.schedules {
                    if s.id == id {
                        s.cancelled = true;
                    }
                }
            }
            Change::UpdateSettings { settings } => self.state.settings = settings,
            Change::AllowChrome { entry } => {
                if self
                    .state
                    .settings
                    .chrome_allowed
                    .iter()
                    .all(|c| c.path != entry.path)
                {
                    self.state.settings.chrome_allowed.push(entry);
                }
            }
            // A fake sets no lock problem: quit and uninstall change nothing.
            Change::Quit | Change::Uninstall => {}
        }
    }
}

impl Backend for FakeBackend {
    fn call(&mut self, req: Request) -> BackendCall {
        if let Request::Change { change } = &req {
            if self.refuse_changes {
                self.sent.push(req.clone());
                return Ok(Response::Error {
                    message: "a block is active or scheduled, so this is locked".to_string(),
                });
            }
            self.apply(change.clone(), Some(now_millis()));
        }
        self.sent.push(req.clone());
        let res = match req {
            Request::GetStatus => Response::Status {
                status: lockdown_core::ipc::Status {
                    state: self.state.clone(),
                    trusted_now: self.state.last_trusted,
                    locked: self.locked,
                    enforcing_ids: self.state.schedules.iter().map(|s| s.id.clone()).collect(),
                    in_break_ids: Vec::new(),
                    time_ok: self.time_ok,
                    tampered: self.tampered,
                },
            },
            Request::Recent => Response::Recent {
                apps: self.state.recent.clone(),
            },
            _ => Response::Ok,
        };
        Ok(res)
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

/// One row of the lists tab: the name and the kind.
pub fn list_row(list: &AppList) -> (String, String) {
    let kind = match list.kind {
        ListKind::Allow => "Allow",
        ListKind::Block => "Block",
    };
    (list.name.clone(), kind.to_string())
}

/// A date in words for the saved lists (R46): `18 Dec 2026`, in IST.
pub fn date_words(t: Millis) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, _, _) = lockdown_core::ist::ist_parts(t);
    format!("{d} {} {y}", MONTHS[(m - 1) as usize])
}

/// The day set of a weekday repeat in words (R46): "Every weekday" for Monday to Friday,
/// "Every day" for all seven, else the picked days by name.
fn weekday_words(days: &[u8]) -> String {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    if days.len() == 7 {
        return "Every day".to_string();
    }
    if days.len() == 5 && days.iter().all(|d| (0..=4).contains(d)) {
        return "Every weekday".to_string();
    }
    let names: Vec<&str> = days
        .iter()
        .filter_map(|d| DAYS.get(*d as usize).copied())
        .collect();
    if names.is_empty() {
        return "Weekdays".to_string();
    }
    names.join(", ")
}

/// One row of the schedules tab: the list, the span, and the repeat in words (R16, R18, R46).
pub fn sched_row(
    s: &Schedule,
    lists: &[AppList],
    show: &dyn Fn(Millis, bool) -> String,
    use_24h: bool,
) -> (String, String, String) {
    let list = lists
        .iter()
        .find(|l| l.id == s.list_id)
        .map_or_else(|| "unknown list".to_string(), |l| l.name.clone());
    let span = match s.end {
        EndRule::At { end } => show(end, use_24h),
        EndRule::UntilRestart { .. } => "until restart".to_string(),
    };
    let repeat = match &s.repeat {
        None => "once".to_string(),
        Some(Repeat::Daily { until }) => format!("Daily until {}", date_words(*until)),
        Some(Repeat::Weekdays { days, until }) => {
            format!("{} until {}", weekday_words(days), date_words(*until))
        }
    };
    (list, span, repeat)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str) -> AppEntry {
        AppEntry {
            path: format!("C:\\apps\\{name}"),
            name: name.to_string(),
            original_filename: None,
            product_name: None,
            sha256: None,
        }
    }

    fn list(id: &str, name: &str) -> AppList {
        AppList {
            id: id.into(),
            name: name.into(),
            kind: ListKind::Allow,
            apps: vec![app("code.exe")],
        }
    }

    fn settings_24h() -> Settings {
        Settings {
            use_24h: true,
            ..Settings::default()
        }
    }

    #[test]
    fn fake_applies_changes_with_no_lock_rules() {
        let mut fake = FakeBackend::default();
        fake.call(Request::Change {
            change: Change::CreateList {
                list: list("l1", "Coding"),
            },
        })
        .expect("a fake keeps no lock rules");
        fake.call(Request::Change {
            change: Change::UpdateSettings {
                settings: settings_24h(),
            },
        })
        .expect("a fake keeps no lock rules");
        fake.call(Request::Change {
            change: Change::AllowChrome {
                entry: app("chrome.exe"),
            },
        })
        .expect("a fake keeps no lock rules");
        assert_eq!(fake.sent.len(), 3);
        assert!(fake.state.lists.iter().any(|l| l.id == "l1"));
        assert!(
            fake.state
                .settings
                .chrome_allowed
                .iter()
                .any(|c| c.path == "C:\\apps\\chrome.exe"),
            "the chrome entry survived the update"
        );
    }

    #[test]
    fn fake_status_shows_schedules_and_a_false_time_ok_flag() {
        let mut fake = FakeBackend::default();
        fake.call(Request::Change {
            change: Change::StartTest {
                list_id: "l1".into(),
                minutes: 5,
                id: "t1".into(),
            },
        })
        .expect("a fake keeps no lock rules");
        let Ok(Response::Status { status }) = fake.call(Request::GetStatus) else {
            panic!("a fake answers GetStatus");
        };
        assert!(status.enforcing_ids.iter().any(|id| id == "t1"));
        assert!(!status.time_ok);
    }
}
