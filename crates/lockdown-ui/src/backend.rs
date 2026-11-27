//! The Backend trait of T16: the UI shows `ipc::Status` and sends `ipc::Request` values; it makes
//! no blocking decision and never calls `lock` here. `PipeBackend` sends them to the service on
//! the local pipe (R34) through lockdown-client. `FakeBackend` keeps the state in memory for the
//! tests and the screenshots: it applies every change with no lock rules.

use std::path::PathBuf;

use lockdown_client::Client;
use lockdown_core::{
    ipc::{Request, Response},
    lock::Change,
    model::{AppList, EndRule, Millis, Repeat, Schedule, State},
    schedule,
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

/// The boot id of this boot (R8), the same value the service reads. Linux reads
/// `/proc/sys/kernel/random/boot_id`, the service's own source (world-readable). Windows
/// holds its boot id in an HKLM registry value; reading it needs an unsafe FFI call or a new
/// dependency, and this crate has neither, so there the UI cannot know the id and hands the
/// empty one the lock accepts (issue 1 of UX round 3).
#[cfg(target_os = "linux")]
pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// The Windows side of `boot_id` (see above): the empty id the lock accepts.
#[cfg(not(target_os = "linux"))]
pub fn boot_id() -> String {
    String::new()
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

pub trait Backend: std::any::Any + Send {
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

/// The longest wait for a change, which may hash new app files (R34 addendum).
const SLOW_CALL: std::time::Duration = std::time::Duration::from_secs(30);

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
        // A change can make the service read and hash new app files, which takes longer
        // than the client's usual limit; the window's thread never waits for it (it runs on
        // the worker), so the limit only says when the service is really gone.
        let slow = matches!(req, Request::Change { .. } | Request::RestartApp { .. });
        let res = match self.client.as_mut() {
            Some(client) => {
                if slow {
                    let _ = client.set_timeout(SLOW_CALL);
                }
                let res = client
                    .call(&req)
                    .map_err(|e| BackendError::Pipe(e.to_string()));
                if slow {
                    let _ = client.set_timeout(lockdown_client::IO_TIMEOUT);
                }
                res
            }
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
    /// The fake's clock: the instant every answer holds now at. `None` reads the wall clock.
    /// The tests freeze it, so the enforcing window is exact (issue 8 of UX round 1).
    pub now: Option<Millis>,
    /// The rows the fake answers as the recently blocked apps (the screenshots fill it).
    pub blocked: Vec<lockdown_core::ipc::BlockedApp>,
}

impl FakeBackend {
    /// The instant the fake answers GetStatus at: the frozen clock, else the wall clock.
    fn clock(&self) -> Millis {
        self.now.unwrap_or_else(now_millis)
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
            Change::TightenSchedule {
                id,
                start_now,
                add_minutes,
            } => {
                let t = now.unwrap_or_else(now_millis);
                if let Some(sc) = self.state.schedules.iter_mut().find(|s| s.id == id) {
                    if start_now && sc.start > t {
                        sc.start = t;
                    }
                    if let EndRule::At { end } = &mut sc.end {
                        *end += i64::from(add_minutes) * 60_000;
                    }
                }
            }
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
                    allowance_min: None,
                    intention: None,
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
                    allowance_min: None,
                    intention: None,
                });
            }
            // The allowance bookkeeping is the core's own; the fake runs it, with no lock.
            c @ (Change::StartAllowance { .. } | Change::StopAllowance { .. }) => {
                let _ = lockdown_core::lock::apply(&mut self.state, c, now, "");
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
            let clock = self.clock();
            self.apply(change.clone(), Some(clock));
        }
        self.sent.push(req.clone());
        let res = match req {
            Request::GetStatus => {
                // The fake reports as enforcing only the schedules whose time window holds
                // now (issue 8 of UX round 1), like the service does. A schedule in a break
                // is not enforcing while the break lasts, and the break ids carry it.
                let now = self.clock();
                Response::Status {
                    status: Box::new(lockdown_core::ipc::Status {
                        state: self.state.clone(),
                        trusted_now: self.state.last_trusted,
                        locked: self.locked,
                        enforcing_ids: self
                            .state
                            .schedules
                            .iter()
                            .filter(|s| {
                                schedule::is_enforcing(s, now, "")
                                    && !schedule::allowance_running(
                                        s,
                                        &self.state.allowance_use,
                                        now,
                                        "",
                                    )
                            })
                            .map(|s| s.id.clone())
                            .collect(),
                        in_break_ids: self
                            .state
                            .schedules
                            .iter()
                            .filter(|s| !s.cancelled && schedule::in_break(s, now))
                            .map(|s| s.id.clone())
                            .collect(),
                        time_ok: self.time_ok,
                        tampered: self.tampered,
                        allowance: self
                            .state
                            .schedules
                            .iter()
                            .filter(|s| {
                                s.allowance_min.is_some()
                                    && schedule::current_occurrence_start(s, now, "").is_some()
                            })
                            .map(|s| {
                                let budget =
                                    schedule::allowance_budget_ms(s.allowance_min.unwrap_or(0));
                                let row = schedule::current_allowance(
                                    s,
                                    &self.state.allowance_use,
                                    now,
                                    "",
                                );
                                lockdown_core::ipc::AllowanceView {
                                    schedule_id: s.id.clone(),
                                    budget_ms: budget,
                                    used_ms: row.map_or(0, |u| {
                                        schedule::allowance_used_at(u, now).min(budget)
                                    }),
                                    running: schedule::allowance_running(
                                        s,
                                        &self.state.allowance_use,
                                        now,
                                        "",
                                    ),
                                }
                            })
                            .collect(),
                        recent_blocked: self.blocked.clone(),
                    }),
                }
            }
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

/// The clock of an instant without the date, in IST (R13): `16:13` or `4:13 PM`. The summary
/// lines use it, so they read like the window's times.
pub fn ist_clock_words(t: Millis, use_24h: bool) -> String {
    // The core formats the date and the clock together; the clock is what follows the date.
    lockdown_core::ist::format_ist(t, use_24h)
        .split_once(' ')
        .map(|(_, clock)| clock.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// The time left of a running block in words (issue 2 of UX round 3): `45 min left`,
/// `3 h left`, `1 h 30 min left`, or `under a minute left`. A whole hour never shows
/// its zero minutes.
pub fn time_left(end: Millis, now: Millis) -> String {
    let mins = end.saturating_sub(now) / 60_000;
    if mins < 1 {
        "under a minute left".to_string()
    } else if mins >= 60 {
        let h = mins / 60;
        let m = mins % 60;
        if m == 0 {
            format!("{h} h left")
        } else {
            format!("{h} h {m} min left")
        }
    } else {
        format!("{mins} min left")
    }
}

/// The next instant a schedule starts at or after `now`: its own start, or the first future
/// occurrence of its repeat inside the next 7 days. `None` when none is coming.
pub fn next_start(s: &Schedule, now: Millis) -> Option<Millis> {
    if s.start >= now {
        return Some(s.start);
    }
    let week = 7 * 86_400_000;
    schedule::occurrences(s, now, now + week)
        .into_iter()
        .map(|(start, _end)| start)
        .find(|start| *start >= now)
}

/// One row of the schedules table: the list, the start, the end, the repeat, and the state
/// (Waiting, Running, Ended) in words (R16, R18, R46, issue 5 of UX round 1). The dates go
/// through the friendly words of vm.rs (issue 3 of UX round 2): the caller hands both pieces
/// in, so this file adds no date format of its own.
pub fn sched_row(
    s: &Schedule,
    lists: &[AppList],
    show: &dyn Fn(Millis, Millis, bool) -> String,
    show_date: &dyn Fn(Millis, Millis) -> String,
    use_24h: bool,
    now: Millis,
) -> (String, String, String, String, String) {
    let list = lists
        .iter()
        .find(|l| l.id == s.list_id)
        .map_or_else(|| "unknown list".to_string(), |l| l.name.clone());
    let starts = show(s.start, now, use_24h);
    let ends = match &s.end {
        EndRule::At { end } => show(*end, now, use_24h),
        EndRule::UntilRestart { .. } => "until restart".to_string(),
    };
    let repeat = match &s.repeat {
        None => "once".to_string(),
        Some(Repeat::Daily { until }) => format!("Daily until {}", show_date(*until, now)),
        Some(Repeat::Weekdays { days, until }) => {
            format!("{} until {}", weekday_words(days), show_date(*until, now))
        }
    };
    let state = if schedule::has_ended(s, now, "") {
        "Ended"
    } else if schedule::is_in_occurrence(s, now, "") {
        "Running"
    } else {
        "Waiting"
    };
    (list, starts, ends, repeat, state.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockdown_core::model::ListKind;

    fn app(name: &str) -> AppEntry {
        AppEntry {
            path: format!("C:\\apps\\{name}"),
            name: name.to_string(),
            original_filename: None,
            product_name: None,
            sha256: None,
            size: None,
            signer: None,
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
    fn r07_time_left_text() {
        // The time left reads as the user counts (issue 2 of UX round 3): plain minutes,
        // whole hours with no zero minutes, and hours with minutes (R7).
        let now = 1_771_900_000_000;
        let min = 60_000;
        assert_eq!(time_left(now + 45 * min, now), "45 min left");
        assert_eq!(time_left(now + 180 * min, now), "3 h left");
        assert_eq!(time_left(now + 90 * min, now), "1 h 30 min left");
        assert_eq!(time_left(now + 125 * min, now), "2 h 5 min left");
        assert_eq!(time_left(now + 59 * min, now), "59 min left");
        assert_eq!(time_left(now + 30_000, now), "under a minute left");
        // A past end (the tick is late) reads as under a minute, never a negative (R7).
        assert_eq!(time_left(now - 5 * min, now), "under a minute left");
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
