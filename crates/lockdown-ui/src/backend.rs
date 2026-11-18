//! The Backend trait of T16: the UI shows `ipc::Status` and sends `ipc::Request` values; it makes
//! no blocking decision and never calls `lock` here. `PipeBackend` sends them to the service on
//! the local pipe (R34) through lockdown-client. `FakeBackend` keeps the state in memory for the
//! tests and the screenshots: it applies every change with no lock rules.

use std::path::PathBuf;

use lockdown_client::Client;
use lockdown_core::{
    ipc::{Request, Response},
    lock::Change,
    model::{AppEntry, AppList, EndRule, ListKind, Millis, Schedule, Settings, State},
};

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
    /// The service refused the request.
    Rejected(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendError::Pipe(m) => write!(f, "the pipe is down: {m}"),
            BackendError::Rejected(m) => write!(f, "the service says no: {m}"),
        }
    }
}

impl std::error::Error for BackendError {}

pub type BackendCall = Result<Response, BackendError>;

pub trait Backend: std::any::Any {
    fn call(&mut self, req: Request) -> BackendCall;
    /// The downcast for the tests: both backends hold themselves (Any).
    fn as_any(&self) -> &dyn std::any::Any;
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
}

fn now_millis() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as Millis)
        .unwrap_or(0)
}

/// The backend for the pipe to the service (R34).
pub struct PipeBackend {
    client: Client,
}

impl PipeBackend {
    pub fn connect() -> Result<Self, BackendError> {
        let client = Client::connect(&read_token()?).map_err(|e| BackendError::Pipe(e.to_string()))?;
        Ok(Self { client })
    }
}

impl Backend for PipeBackend {
    fn call(&mut self, req: Request) -> BackendCall {
        self.client
            .call(&req)
            .map_err(|e| BackendError::Pipe(e.to_string()))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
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
}

impl FakeBackend {
    /// The state after the applied changes, for a test that reads it back.
    pub fn stored(&self) -> &State {
        &self.state
    }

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
            self.apply(change.clone(), Some(now_millis()));
        }
        self.sent.push(req.clone());
        let res = match req {
            Request::GetStatus => Response::Status {
                status: lockdown_core::ipc::Status {
                    state: self.state.clone(),
                    trusted_now: self.state.last_trusted,
                    locked: false,
                    enforcing_ids: self.state.schedules.iter().map(|s| s.id.clone()).collect(),
                    in_break_ids: Vec::new(),
                    time_ok: false,
                },
            },
            Request::Recent => Response::Recent {
                apps: self.state.recent.clone(),
            },
            _ => Response::Ok,
        };
        Ok(res)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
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

/// One row of the schedules tab: the list, the span, and the repeat (R16, R18).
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
        Some(_) => "repeats".to_string(),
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
            change: Change::AllowChrome { entry: app("chrome.exe") },
        })
        .expect("a fake keeps no lock rules");
        assert_eq!(fake.sent.len(), 3);
        assert!(fake.stored().lists.iter().any(|l| l.id == "l1"));
        assert_eq!(
            fake.stored()
                .settings
                .chrome_allowed
                .iter()
                .any(|c| c.path == "C:\\apps\\chrome.exe"),
            true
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
        assert!(
            status
                .enforcing_ids
                .iter()
                .any(|id| id == "t1")
        );
        assert_eq!(status.time_ok, false);
    }
}
