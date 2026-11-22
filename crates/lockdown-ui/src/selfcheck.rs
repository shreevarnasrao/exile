//! The Health section of Status. Live lines say whether the parts that enforce a block work
//! now; the check proves the closing path end to end: it starts a copy of this program
//! under another name, blocks that copy with a test block, waits until the service
//! closes it, and removes everything it made. Nothing else is blocked, because the list
//! names only the copy. The check's list, block and closed copy are hidden from the rest of
//! the app ([`hide`]), so they make no notice, card or "Recently blocked" row.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lockdown_core::ipc::{Request, Response, Status};
use lockdown_core::lock::Change;
use lockdown_core::model::{AppList, ListKind};

/// The name of the check's own list.
pub const CHECK_LIST: &str = "Lockdown self-check";
/// The file name of the copy the check blocks.
pub const PROBE_FILE: &str = if cfg!(windows) {
    "lockdown-check.exe"
} else {
    "lockdown-check"
};
/// The start of the ids of the check's list and test block; the service knows its test block
/// by it and starts no Chrome, Task Manager or Settings rule for it.
const CHECK_ID_PREFIX: &str = lockdown_core::model::SELF_CHECK_ID_PREFIX;
/// How long the service has to close the copy.
const CLOSE_WITHIN: Duration = Duration::from_secs(10);

/// True for the path of the check's copy.
pub fn is_probe(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|f| f.eq_ignore_ascii_case(PROBE_FILE))
}

/// Remove the check's list, its blocks and its closed copy from a status, so the window, the
/// tray and the notices never show them.
pub fn hide(st: &mut Status) {
    let ids: Vec<String> = st
        .state
        .lists
        .iter()
        .filter(|l| l.name == CHECK_LIST)
        .map(|l| l.id.clone())
        .collect();
    let sched: Vec<String> = st
        .state
        .schedules
        .iter()
        .filter(|s| ids.contains(&s.list_id) || s.id.starts_with(CHECK_ID_PREFIX))
        .map(|s| s.id.clone())
        .collect();
    st.state.lists.retain(|l| !ids.contains(&l.id));
    st.state.schedules.retain(|s| !sched.contains(&s.id));
    st.enforcing_ids.retain(|i| !sched.contains(i));
    st.in_break_ids.retain(|i| !sched.contains(i));
    st.recent_blocked.retain(|b| !is_probe(&b.path));
}

/// One live line of the Health section: whether it is good, and its words.
pub type HealthLine = (bool, String);

/// The live lines, from the last status (`None`: the service did not answer) and the
/// service's window health (`None`: not known).
pub fn live_lines(status: Option<&Status>, window: Option<(bool, Option<i64>)>) -> Vec<HealthLine> {
    let Some(st) = status else {
        return vec![(
            false,
            "The Lockdown service does not answer. Nothing is blocked until it runs again: restart the computer.".into(),
        )];
    };
    let mut out = vec![(true, "The Lockdown service runs and answers.".to_string())];
    if st.state.settings.protection_on {
        out.push((true, "Protection is on.".into()));
    } else {
        out.push((
            false,
            "Protection is off in Settings: blocks close nothing.".into(),
        ));
    }
    if st.time_ok {
        out.push((true, "The time is confirmed.".into()));
    } else {
        out.push((
            false,
            "The time is not confirmed yet. Running blocks stay on until it is.".into(),
        ));
    }
    if st.tampered {
        out.push((
            false,
            "The saved state failed its check and was reset.".into(),
        ));
    }
    match window {
        Some((true, Some(age))) if age <= 5_000 => {
            out.push((true, "The desktop part sends window data.".into()));
        }
        Some((true, _)) => out.push((
            false,
            "The desktop part sends no window data. Allow lists then close every app not on the list, Windows helpers too. Restart the computer if this stays.".into(),
        )),
        _ => {}
    }
    out
}

/// What the check found: passed or not, and its words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckResult {
    pub ok: bool,
    pub text: String,
}

/// Run the check through `call` (one pipe request, one reply).
pub fn run(call: &mut dyn FnMut(Request) -> Result<Response, String>) -> CheckResult {
    let dir = std::env::temp_dir().join(format!("lockdown-check-{}", std::process::id()));
    let list_id = format!("{CHECK_ID_PREFIX}{}", stamp());
    let test_id = format!("{list_id}-test");
    let result = run_in(call, &dir, &list_id, &test_id);
    // Always clean up, whatever happened above.
    let _ = call(Request::Change {
        change: Change::CancelTest { id: test_id },
    });
    let _ = call(Request::Change {
        change: Change::DeleteList { id: list_id },
    });
    let _ = std::fs::remove_dir_all(&dir);
    match result {
        Ok(ms) => CheckResult {
            ok: true,
            text: format!(
                "Passed: Lockdown closed a blocked test app in {:.1} s.",
                ms as f64 / 1000.0
            ),
        },
        Err(e) => CheckResult {
            ok: false,
            text: format!("Failed: {e}"),
        },
    }
}

fn run_in(
    call: &mut dyn FnMut(Request) -> Result<Response, String>,
    dir: &Path,
    list_id: &str,
    test_id: &str,
) -> Result<u128, String> {
    let status = match call(Request::GetStatus)? {
        Response::Status { status } => *status,
        other => return Err(format!("the service answered {other:?}")),
    };
    if !status.state.settings.protection_on {
        return Err("protection is off in Settings.".into());
    }
    clean_old(call, &status);

    std::fs::create_dir_all(dir).map_err(|e| format!("cannot make a test folder: {e}"))?;
    let probe: PathBuf = dir.join(PROBE_FILE);
    let me = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    std::fs::copy(&me, &probe).map_err(|e| format!("cannot copy the test app: {e}"))?;
    let probe_s = probe.to_string_lossy().into_owned();
    let entry = lockdown_client::app_entry(&probe_s)
        .map_err(|e| format!("cannot read the test app: {e}"))?;

    ok(call(Request::Change {
        change: Change::CreateList {
            list: AppList {
                id: list_id.to_string(),
                name: CHECK_LIST.to_string(),
                kind: ListKind::Block,
                apps: vec![entry],
            },
        },
    })?)?;
    let mut child = std::process::Command::new(&probe)
        .arg("--probe")
        .spawn()
        .map_err(|e| format!("cannot start the test app: {e}"))?;
    let started = ok(call(Request::Change {
        change: Change::StartTest {
            list_id: list_id.to_string(),
            // The shortest test block; the check cancels it as soon as the app closed.
            minutes: 5,
            id: test_id.to_string(),
        },
    })?);
    if let Err(e) = started {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let t0 = Instant::now();
    while t0.elapsed() < CLOSE_WITHIN {
        if let Ok(Some(_)) = child.try_wait() {
            return Ok(t0.elapsed().as_millis());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(format!(
        "the blocked test app was still open after {} s. Blocks may not close apps: restart the computer, then run the check again.",
        CLOSE_WITHIN.as_secs()
    ))
}

/// A check that stopped half way (the window closed) leaves its list and block: end them.
fn clean_old(call: &mut dyn FnMut(Request) -> Result<Response, String>, st: &Status) {
    for list in st.state.lists.iter().filter(|l| l.name == CHECK_LIST) {
        for s in st.state.schedules.iter().filter(|s| s.list_id == list.id) {
            if s.test_mode && !s.cancelled {
                let _ = call(Request::Change {
                    change: Change::CancelTest { id: s.id.clone() },
                });
            }
        }
        let _ = call(Request::Change {
            change: Change::DeleteList {
                id: list.id.clone(),
            },
        });
    }
}

fn ok(res: Response) -> Result<(), String> {
    match res {
        Response::Ok => Ok(()),
        Response::Error { message } => Err(message),
        other => Err(format!("the service answered {other:?}")),
    }
}

fn stamp() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockdown_core::ipc::BlockedApp;
    use lockdown_core::model::{EndRule, Schedule, State};

    fn status() -> Status {
        Status {
            state: State::default(),
            trusted_now: None,
            locked: false,
            enforcing_ids: Vec::new(),
            in_break_ids: Vec::new(),
            time_ok: true,
            tampered: false,
            allowance: Vec::new(),
            recent_blocked: Vec::new(),
        }
    }

    #[test]
    fn hide_removes_only_the_check() {
        let mut st = status();
        for (id, name) in [("c1", CHECK_LIST), ("l1", "Games")] {
            st.state.lists.push(AppList {
                id: id.into(),
                name: name.into(),
                kind: ListKind::Block,
                apps: Vec::new(),
            });
        }
        // t1 is on the check's list; check-9-test is an old check whose list is gone.
        for (id, list) in [("t1", "c1"), ("s1", "l1"), ("check-9-test", "check-9")] {
            st.state.schedules.push(Schedule {
                id: id.into(),
                list_id: list.into(),
                start: 0,
                end: EndRule::At { end: 60_000 },
                repeat: None,
                breaks: None,
                test_mode: true,
                cancelled: false,
                allowance_min: None,
                intention: None,
            });
        }
        st.enforcing_ids = vec!["t1".into(), "s1".into()];
        st.recent_blocked = vec![
            BlockedApp {
                name: PROBE_FILE.into(),
                path: format!(r"C:\Temp\x\{PROBE_FILE}"),
                at: 1,
            },
            BlockedApp {
                name: "game.exe".into(),
                path: r"C:\Games\game.exe".into(),
                at: 2,
            },
        ];
        hide(&mut st);
        assert_eq!(st.state.lists.len(), 1);
        assert_eq!(st.state.lists[0].id, "l1");
        assert_eq!(st.state.schedules.len(), 1);
        assert_eq!(st.enforcing_ids, vec!["s1".to_string()]);
        assert_eq!(st.recent_blocked.len(), 1);
        assert_eq!(st.recent_blocked[0].name, "game.exe");
    }

    #[test]
    fn live_lines_name_what_is_wrong() {
        let down = live_lines(None, None);
        assert_eq!(down.len(), 1);
        assert!(!down[0].0);

        let st = status();
        let good = live_lines(Some(&st), Some((true, Some(900))));
        assert!(good.iter().all(|(ok, _)| *ok), "{good:?}");

        let stale = live_lines(Some(&st), Some((true, Some(9_000))));
        assert!(stale.iter().any(|(ok, t)| !ok && t.contains("window data")));
        let none = live_lines(Some(&st), Some((true, None)));
        assert!(none.iter().any(|(ok, _)| !ok));

        // Linux: no window data at all, and no line about it.
        let linux = live_lines(Some(&st), Some((false, None)));
        assert!(linux.iter().all(|(_, t)| !t.contains("window data")));

        let mut off = status();
        off.state.settings.protection_on = false;
        off.time_ok = false;
        let bad = live_lines(Some(&off), None);
        assert_eq!(bad.iter().filter(|(ok, _)| !ok).count(), 2);
    }

    #[test]
    fn probe_path_is_known() {
        assert!(is_probe(&format!(
            r"C:\Users\u\AppData\Local\Temp\x\{PROBE_FILE}"
        )));
        assert!(is_probe(&format!("/tmp/x/{PROBE_FILE}")));
        assert!(!is_probe(r"C:\Program Files\Lockdown\lockdown.exe"));
    }
}
