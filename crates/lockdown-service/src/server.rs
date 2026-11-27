//! The pipe protocol handlers (R34, R32): the hello gate and one request -> one response.
//!
//! The transport (T20, T21) logs the caller (it does not refuse by user) and calls `check_hello` before `handle`;
//! `handle` itself is OS-neutral so its tests run anywhere.

#![allow(dead_code)] // used by the transport and the runner loop (T20, T23)

use lockdown_core::ipc::{Request, Response, PROTOCOL};
use lockdown_core::lock::{self, Change};
use lockdown_core::matching::path_eq;
#[cfg(feature = "dev-escape")]
use lockdown_core::model::Millis;
use lockdown_core::model::{AppEntry, EndRule, ListKind, Os, ProcessInfo, State};
use lockdown_core::policy::{decide, Verdict};
use std::ops::DerefMut;

use crate::engine::{Caller, Engine};
use crate::platform::api::Platform;

#[cfg(feature = "dev-escape")]
/// R40: no new block in a dev build may outlast 5 minutes.
const DEV_MAX_BLOCK_MS: Millis = 5 * 60_000;

/// True only for a `Hello` with the current protocol and the expected per-boot token (R34). The
/// compare is constant time, so a wrong token cannot be probed byte by byte.
pub fn check_hello(req: &Request, token: &str) -> bool {
    match req {
        Request::Hello {
            protocol,
            token: hello_token,
        } => *protocol == PROTOCOL && tokens_equal(hello_token, token),
        _ => false,
    }
}

/// Answer one request against the engine, from a caller the transport could not identify
/// (the Linux socket, tests). Such a caller's window reports are refused.
pub fn handle<P: Platform>(e: &mut Engine<P>, req: Request) -> Response {
    handle_from(e, req, &Caller::default())
}

/// Answer one request against the engine. `caller` is what the transport read from the OS
/// about the client when it connected (R45 addendum, 22 Nov 2026: only the desktop app may
/// report windows).
pub fn handle_from<P: Platform>(e: &mut Engine<P>, req: Request, caller: &Caller) -> Response {
    match req {
        // The transport checked the token before calling handle (R34).
        Request::Hello { .. } => Response::Ok,
        Request::GetStatus => Response::Status {
            status: Box::new(e.status()),
        },
        Request::Recent => Response::Recent {
            apps: e.state.recent.clone(),
        },
        Request::Change { change } => apply_change(e, change),
        Request::RestartApp { entry } => restart_app(e, entry),
        Request::ReportWindows {
            pids,
            minimize_failed,
        } => match e.report_windows(pids, minimize_failed, caller) {
            Ok(minimize) if minimize.is_empty() => Response::Ok,
            Ok(minimize) => Response::Minimize { pids: minimize },
            Err(refused) => Response::Error {
                message: refused.to_string(),
            },
        },
        Request::Health => {
            let (window_reports, window_report_age_ms) = e.window_health();
            Response::Health {
                window_reports,
                window_report_age_ms,
            }
        }
        #[cfg(feature = "dev-escape")]
        Request::DevEscape => dev_escape(e),
    }
}

/// Answer one request against the shared engine, with the file reading OUTSIDE the engine
/// lock (R34 addendum). `lock` takes the engine lock; the transports pass their own
/// poison-tolerant lock. A Change that adds or replaces entries reads and hashes their files
/// (the RT6W-03 backfill, possibly a multi-GB exe): that part runs between two short locks,
/// so the tick and the window reports never wait for a hash.
/// The caller is unknown here, as for `handle` (the Linux socket).
pub fn handle_shared<P, G>(lock: impl Fn() -> G, req: Request) -> Response
where
    P: Platform,
    G: DerefMut<Target = Engine<P>>,
{
    handle_shared_from(lock, req, &Caller::default())
}

/// `handle_shared` for a caller the transport identified, as for `handle_from` (the Windows
/// pipe, R45 addendum).
pub fn handle_shared_from<P, G>(lock: impl Fn() -> G, req: Request, caller: &Caller) -> Response
where
    P: Platform,
    G: DerefMut<Target = Engine<P>>,
{
    handle_shared_with(lock, req, caller, &read_identity)
}

/// How many times a Change is backfilled again when its stored list changed while the files
/// were read. Another change to the same list in that window is rare; past this the request
/// is refused and the UI can send it again.
const BACKFILL_TRIES: usize = 3;

/// `handle_shared` with the file reader given, so a test can see the lock state while the
/// files are read.
fn handle_shared_with<P, G>(
    lock: impl Fn() -> G,
    req: Request,
    caller: &Caller,
    read: ReadIdentity,
) -> Response
where
    P: Platform,
    G: DerefMut<Target = Engine<P>>,
{
    let change = match req {
        Request::Change { change } if needs_backfill(&change) => change,
        other => return handle_from(&mut *lock(), other, caller),
    };
    for _ in 0..BACKFILL_TRIES {
        // Short lock 1: the checks, and what the backfill needs from the state.
        let (os, stored) = {
            let e = lock();
            if let Some(refused) = refused_change(&*e, &change) {
                return refused;
            }
            (e.platform.os(), stored_apps(&e.state, &change))
        };
        // No lock: read and hash the files.
        let filled = match backfill_change(os, &stored, change.clone(), read) {
            Ok(filled) => filled,
            Err(path) => {
                return Response::Error {
                    message: cannot_read(&path),
                };
            }
        };
        // Short lock 2: re-validate and apply. The backfill is only right for the stored
        // entries it saw; when another request changed them meanwhile, back-fill again.
        let mut e = lock();
        if stored_apps(&e.state, &change) == stored {
            return apply_backfilled(&mut *e, filled);
        }
    }
    Response::Error {
        message: "the list changed while Lockdown read its apps; try again".to_string(),
    }
}

/// Apply one change (R18 to R22, R31): through the core lock, then persisted. A failed save rolls
/// the in-memory state back, so memory and disk never disagree. The caller holds the engine;
/// the pipe uses `handle_shared`, which reads the files without the lock.
fn apply_change<P: Platform>(e: &mut Engine<P>, change: Change) -> Response {
    if let Some(refused) = refused_change(e, &change) {
        return refused;
    }
    let os = e.platform.os();
    let stored = stored_apps(&e.state, &change);
    let change = match backfill_change(os, &stored, change, &read_identity) {
        Ok(change) => change,
        Err(path) => {
            return Response::Error {
                message: cannot_read(&path),
            };
        }
    };
    apply_backfilled(e, change)
}

/// The refusals that come before any file is read: a tampered state (R35) and, in a dev
/// build, a block over 5 minutes (R40).
fn refused_change<P: Platform>(e: &Engine<P>, change: &Change) -> Option<Response> {
    if e.tampered && !allowed_while_tampered(change) {
        return Some(tampered_error());
    }
    #[cfg(feature = "dev-escape")]
    if dev_block_too_long(change) {
        return Some(Response::Error {
            message: "debug builds block at most 5 minutes".to_string(),
        });
    }
    None
}

/// Apply a change whose entries are already backfilled. The refusals run again here, under
/// the same lock as the apply, so a state that turned tampered meanwhile still refuses.
fn apply_backfilled<P: Platform>(e: &mut Engine<P>, change: Change) -> Response {
    if let Some(refused) = refused_change(e, &change) {
        return refused;
    }
    let before = e.state.clone();
    let boot_id = e.platform.boot_id();
    let now = e.trusted_now();
    let change = fill_boot_id(change, &boot_id);
    match lock::apply(&mut e.state, change, now, &boot_id) {
        Ok(()) => {
            if e.store.save(&e.state).is_err() {
                e.state = before;
                return Response::Error {
                    message: "could not save the state".to_string(),
                };
            }
            Response::Ok
        }
        Err(err) => Response::Error {
            message: err.to_string(),
        },
    }
}

/// R32: the UI asks to start an allowed app again. The engine only decides; the state is not
/// touched, and the UI then starts the app itself as the user.
fn restart_app<P: Platform>(e: &Engine<P>, entry: AppEntry) -> Response {
    let boot_id = e.platform.boot_id();
    let input = e.policy_input(e.trusted_now(), &boot_id);
    let p = ProcessInfo {
        pid: 0,
        ppid: 0,
        path: entry.path.clone(),
        name: entry.name.clone(),
        original_filename: entry.original_filename.clone(),
        product_name: entry.product_name.clone(),
        sha256: entry.sha256.clone(),
        session: 1,
        has_window: true,
        file_user_writable: false,
        microsoft_signed: false,
        cmdline: Vec::new(),
        arg_files: Vec::new(),
        arg_overflow: false,
        signer: None,
    };
    match decide(&input, &p) {
        Verdict::Allow => Response::Ok,
        Verdict::Block => Response::Error {
            message: "that app is blocked now".to_string(),
        },
    }
}

/// R35: on a tampered state only changes that add blocking pass. RT7L-03 (R31): ending a
/// test-mode block is not a loosening — a test block ends by itself at its 10-minute
/// deadline, and the lock still refuses a CancelTest for anything that is not a test.
fn allowed_while_tampered(change: &Change) -> bool {
    matches!(
        change,
        Change::CreateList { .. }
            | Change::AddSchedule { .. }
            | Change::StartNow { .. }
            | Change::StartTest { .. }
            | Change::CancelTest { .. }
            | Change::StopAllowance { .. }
            | Change::TightenSchedule { .. }
    )
}

fn tampered_error() -> Response {
    Response::Error {
        message: "state was tampered with; only stricter changes are allowed".to_string(),
    }
}

/// R8: an Until-restart schedule always ends at the restart of THIS boot. Only the service knows
/// the boot id (on Windows the UI cannot read it), so the id a client sends is replaced. A client
/// cannot use this to weaken a block: it only makes the block hold until the next restart.
fn fill_boot_id(change: Change, boot_id: &str) -> Change {
    match change {
        Change::AddSchedule { mut schedule } => {
            if let EndRule::UntilRestart { boot_id: id } = &mut schedule.end {
                *id = boot_id.to_string();
            }
            Change::AddSchedule { schedule }
        }
        other => other,
    }
}

/// RT6W-03 (RT6W-07, RT7W-01): an imported or hand-made entry can carry no hash or a wrong
/// size, and an allowed user-writable Chrome is then never allowed. Before the lock applies
/// the change, every entry of a Block list that is created or replaced, and every Chrome
/// entry, whose path is an existing regular file takes the sha256, size and PE names from
/// lockdown_client::app_entry (the given path and name stay). A NEW block entry that still
/// has no sha256 or no size after the backfill — its file is missing or cannot be read —
/// refuses the change (fail closed, RT8W-02, RT8L-01); entries already stored at the same
/// path stay as they are. Allow-list entries are not affected.
fn backfill_change(
    os: Os,
    stored: &[AppEntry],
    change: Change,
    read: ReadIdentity,
) -> Result<Change, String> {
    match change {
        Change::CreateList { mut list } => {
            if list.kind == ListKind::Block {
                list.apps = list
                    .apps
                    .into_iter()
                    .map(|a| backfilled_entry(a, os, &[], read))
                    .collect::<Result<Vec<_>, _>>()?;
            }
            Ok(Change::CreateList { list })
        }
        Change::UpdateList { mut list } => {
            if list.kind == ListKind::Block {
                list.apps = list
                    .apps
                    .into_iter()
                    .map(|a| backfilled_entry(a, os, stored, read))
                    .collect::<Result<Vec<_>, _>>()?;
            }
            Ok(Change::UpdateList { list })
        }
        Change::AllowChrome { entry } => Ok(Change::AllowChrome {
            entry: backfilled_entry(entry, os, &[], read)?,
        }),
        other => Ok(other),
    }
}

/// True for the changes whose entries the backfill reads files for.
fn needs_backfill(change: &Change) -> bool {
    match change {
        Change::CreateList { list } | Change::UpdateList { list } => list.kind == ListKind::Block,
        Change::AllowChrome { .. } => true,
        _ => false,
    }
}

/// The stored entries the backfill keeps for this change: the stored apps of the Block list
/// an UpdateList replaces, else none. A copy, so the files can be read without the lock.
fn stored_apps(state: &State, change: &Change) -> Vec<AppEntry> {
    match change {
        Change::UpdateList { list } if list.kind == ListKind::Block => state
            .lists
            .iter()
            .find(|l| l.id == list.id)
            .map(|l| l.apps.clone())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Reads one file's identity (sha256, size, PE names); `Err` when the path is not a regular
/// file or cannot be read.
type ReadIdentity<'a> = &'a dyn Fn(&str) -> Result<AppEntry, ()>;

/// The real reader: lockdown_client::app_entry on an existing regular file.
fn read_identity(path: &str) -> Result<AppEntry, ()> {
    if !std::path::Path::new(path).is_file() {
        return Err(());
    }
    lockdown_client::app_entry(path).map_err(|_| ())
}

fn cannot_read(path: &str) -> String {
    format!("Lockdown cannot read {path}. Add the app when its file is there.")
}

/// One entry of the backfill: the stored entry at the same path wins, then the file's own
/// identity when the file exists and can be read. `Err(path)` when a new block entry cannot
/// be identified (its file is missing or unreadable).
fn backfilled_entry(
    entry: AppEntry,
    os: Os,
    stored: &[AppEntry],
    read: ReadIdentity,
) -> Result<AppEntry, String> {
    if let Some(kept) = stored.iter().find(|s| path_eq(&s.path, &entry.path, os)) {
        return Ok(kept.clone());
    }
    match read(&entry.path) {
        Ok(read) => Ok(AppEntry {
            path: entry.path,
            name: entry.name,
            ..read
        }),
        // The file is missing or cannot be read: the caller refuses the change.
        Err(()) => Err(entry.path),
    }
}

/// R40: in a dev build a new StartNow, StartTest or AddSchedule longer than 5 minutes is refused.
#[cfg(feature = "dev-escape")]
fn dev_block_too_long(change: &Change) -> bool {
    match change {
        Change::StartNow { minutes, .. } | Change::StartTest { minutes, .. } => *minutes > 5,
        Change::AddSchedule { schedule } => match &schedule.end {
            EndRule::At { end } => end - schedule.start > DEV_MAX_BLOCK_MS,
            EndRule::UntilRestart { .. } => true,
        },
        // The longer block is judged by the service before it applies (R40): any extension
        // in a dev build is refused, so a dev block never runs past 5 minutes.
        Change::TightenSchedule { add_minutes, .. } => *add_minutes > 0,
        _ => false,
    }
}

/// R40, R47: the developer escape. Cancels every schedule that started less than 5 minutes ago;
/// a block started longer ago keeps running, so the escape can never reach past 5 minutes.
#[cfg(feature = "dev-escape")]
fn dev_escape<P: Platform>(e: &mut Engine<P>) -> Response {
    let Some(now) = e.trusted_now() else {
        return Response::Error {
            message: "trusted time unknown".to_string(),
        };
    };
    let before = e.state.clone();
    let mut any_cancelled = false;
    for s in e.state.schedules.iter_mut() {
        if !s.cancelled && now >= s.start && now - s.start < DEV_MAX_BLOCK_MS {
            s.cancelled = true;
            any_cancelled = true;
        }
    }
    if !any_cancelled {
        return Response::Ok;
    }
    e.state.generation += 1;
    if e.store.save(&e.state).is_err() {
        e.state = before;
        return Response::Error {
            message: "could not save the state".to_string(),
        };
    }
    Response::Ok
}

/// Constant-time byte equality: the loops always run over the longer input, and the answer comes
/// from accumulated differences only.
fn tokens_equal(provided: &str, expected: &str) -> bool {
    let (a, b) = (provided.as_bytes(), expected.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::testutil::*;
    use crate::engine::{testutil, Event};
    use crate::store::LoadResult;

    fn corrupted(path: &std::path::Path) {
        let mut bytes = std::fs::read(path).expect("read the state file");
        let pos = bytes
            .iter()
            .position(|&b| b == b'\n')
            .expect("the state file has a header line")
            + 1;
        bytes[pos] ^= 0x01;
        std::fs::write(path, &bytes).expect("write the corrupted file");
    }

    /// R34 (server part): the hello gate accepts the right protocol and token, and refuses a
    /// wrong token, a wrong protocol, and a non-Hello request.
    #[test]
    fn r34_ui_pipe() {
        let hello = |protocol: u32, token: &str| Request::Hello {
            protocol,
            token: token.to_string(),
        };
        assert!(check_hello(&hello(PROTOCOL, "tok-1"), "tok-1"));
        assert!(!check_hello(&hello(PROTOCOL, "tok-2"), "tok-1"));
        assert!(!check_hello(&hello(PROTOCOL + 1, "tok-1"), "tok-1"));
        assert!(!check_hello(&Request::GetStatus, "tok-1"));
        assert!(!check_hello(
            &Request::Change {
                change: Change::Quit
            },
            "tok-1"
        ));
        // handle answers a Hello with Ok (the transport gates the token).
        let tmp = tempfile::tempdir().expect("temp dir");
        save_seed(tmp.path(), |_| {});
        let (store, load) = open_store(tmp.path());
        let mut e = Engine::new(linux_platform(BOOT1, Vec::new()), store, load, INSTALL);
        assert_eq!(handle(&mut e, hello(PROTOCOL, "wrong")), Response::Ok);
    }

    /// R12 addendum (22 Nov 2026): the answer to a window report names the pids the desktop
    /// part must minimize, and the next report's `minimize_failed` makes the service close
    /// them. A report from a UI without the new field still decodes.
    #[test]
    fn r12_window_report_answers_the_pids_to_minimize() {
        let old: Request =
            lockdown_core::ipc::decode(r#"{"req":"report_windows","pids":[61]}"#).expect("decodes");
        assert_eq!(
            old,
            Request::ReportWindows {
                pids: vec![61],
                minimize_failed: Vec::new()
            }
        );
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let game = r"C:\Games\game.exe";
        save_seed(&dir, |st| {
            st.lists.push(testutil::block_list("l1", &[game]));
            st.schedules
                .push(testutil::at_schedule("s1", "l1", T0, T0 + 30 * MIN));
            st.settings.action = lockdown_core::model::BlockAction::Minimize;
            st.last_trusted = Some(T0);
        });
        let mut plat = testutil::FakePlatform::new(Os::Windows, BOOT1);
        plat.procs = vec![proc(61, game)];
        let (store, load) = open_store(&dir);
        let install = r"C:\Program Files\Lockdown";
        let mut e = Engine::new(plat, store, load, install);
        e.use_window_reports();
        anchor_now(&mut e, T0);
        // The real desktop app in session 1 (R45 addendum: only it may report).
        let app = Caller {
            path: Some(format!(r"{install}\lockdown.exe")),
            session: Some(1),
        };
        let report = |failed: Vec<u32>| Request::ReportWindows {
            pids: vec![61],
            minimize_failed: failed,
        };
        let handle = |e: &mut Engine<testutil::FakePlatform>, req| handle_from(e, req, &app);

        assert_eq!(handle(&mut e, report(Vec::new())), Response::Ok);
        e.tick();
        assert!(e.platform.killed.is_empty());
        assert_eq!(
            handle(&mut e, report(Vec::new())),
            Response::Minimize { pids: vec![61] }
        );
        assert_eq!(
            lockdown_core::ipc::encode(&Response::Minimize { pids: vec![61] }),
            "{\"res\":\"minimize\",\"pids\":[61]}\n"
        );

        assert_eq!(handle(&mut e, report(vec![61])), Response::Ok);
        e.tick();
        assert_eq!(e.platform.killed, vec![61]);
    }

    /// R8 (owner, 23 Nov 2026): a new Until-restart schedule is refused, whatever boot id it
    /// carries, because a restart was too easy a way out. Nothing is stored and nothing is
    /// blocked by it.
    #[test]
    fn r08_until_restart_is_refused() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists
                .push(testutil::block_list("l1", &["/opt/games/game"]));
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(51, "/opt/games/game")]);
        anchor_now(&mut e, T0);
        for (id, sent) in [("u1", ""), ("u2", "someone-else")] {
            let schedule = testutil::until_restart_schedule(id, "l1", T0, sent);
            let r = handle(
                &mut e,
                Request::Change {
                    change: Change::AddSchedule { schedule },
                },
            );
            assert!(matches!(r, Response::Error { .. }), "{r:?}");
        }
        assert!(e.state.schedules.is_empty());
        e.tick();
        assert!(e.platform.killed.is_empty());
    }

    /// R31: a test-mode block starts via handle, enforces, and a CancelTest stops it.
    #[test]
    fn r31_test_mode_cancel() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(41, "/opt/games/game")]);
        anchor_now(&mut e, T0);

        let started = handle(
            &mut e,
            Request::Change {
                change: Change::StartTest {
                    list_id: "l1".to_string(),
                    minutes: 5,
                    id: "tst".to_string(),
                },
            },
        );
        assert_eq!(started, Response::Ok);
        e.tick();
        assert_eq!(e.platform.killed, vec![41]);

        let cancelled = handle(
            &mut e,
            Request::Change {
                change: Change::CancelTest {
                    id: "tst".to_string(),
                },
            },
        );
        assert_eq!(cancelled, Response::Ok);
        e.tick();
        assert_eq!(e.platform.killed.len(), 1);
    }

    /// R32: restart is allowed for an allowed app, refused for a blocked one, and never changes
    /// the state.
    #[test]
    fn r32_restart_allowed_app() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 20 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![]);
        anchor_now(&mut e, T0);
        let before = e.state.clone();

        assert_eq!(
            handle(
                &mut e,
                Request::RestartApp {
                    entry: app("/home/u/ide"),
                },
            ),
            Response::Ok
        );
        assert_eq!(
            handle(
                &mut e,
                Request::RestartApp {
                    entry: app("/opt/games/game"),
                },
            ),
            Response::Error {
                message: "that app is blocked now".to_string()
            }
        );
        assert_eq!(e.state, before);
    }

    /// R35 (through the engine and handle): a one-byte edit of a state file makes the store fall
    /// back to the backup; two bad copies are tampered: the tampered flag shows, a loosening
    /// change is refused, and StartNow still passes.
    #[test]
    fn r35_tamper_evident_state() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
        });
        // One bad byte in the primary: the engine loads the backup, not a tampered state.
        corrupted(&dir.join("state.lds"));
        let (_, load) = open_store(&dir);
        assert!(matches!(load, LoadResult::Loaded(_)));

        // Both copies bad: tampered.
        corrupted(&dir.join("state.bak.lds"));
        let (store, load) = open_store(&dir);
        assert!(matches!(load, LoadResult::Tampered));
        let mut e = Engine::new(linux_platform(BOOT1, Vec::new()), store, load, INSTALL);
        assert!(e.status().tampered);

        // A loosening change is refused with the tamper message.
        let mut weaker = e.state.settings.clone();
        weaker.protection_on = false;
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::UpdateSettings { settings: weaker },
                },
            ),
            Response::Error {
                message: "state was tampered with; only stricter changes are allowed".to_string()
            }
        );
        // Stricter changes still pass once trusted time is known.
        anchor_now(&mut e, T0);
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::CreateList {
                        list: allow_list("l2", &["/home/u/ide"]),
                    },
                },
            ),
            Response::Ok
        );
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::StartNow {
                        list_id: "l2".to_string(),
                        minutes: 5,
                        id: "s-new".to_string(),
                    },
                },
            ),
            Response::Ok
        );
    }

    /// R14: BlockStarted and BlockEnded fire on the transitions; the notify switches can be
    /// turned off while locked and the block still enforces.
    #[test]
    fn r14_notifications() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.schedules
                .push(at_schedule("s1", "l1", T0, T0 + 10 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(55, "/opt/games/game")]);
        anchor_now(&mut e, T0);

        let events = e.tick();
        assert!(events.contains(&Event::BlockStarted {
            id: "s1".to_string()
        }));

        // Turning every notice off while locked is accepted (R14).
        let mut quieter = e.state.settings.clone();
        quieter.notify_block_start = false;
        quieter.notify_block_end = false;
        quieter.notify_break_start = false;
        quieter.notify_break_end = false;
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::UpdateSettings { settings: quieter },
                },
            ),
            Response::Ok
        );

        // The block still enforces with the notices off.
        e.platform.mono += MIN;
        e.tick();
        assert_eq!(e.platform.killed, vec![55, 55]);

        // Past the end: BlockEnded, and nothing is killed any more.
        e.platform.mono += 10 * MIN;
        let events = e.tick();
        assert!(events.contains(&Event::BlockEnded {
            id: "s1".to_string()
        }));
        assert_eq!(e.platform.killed.len(), 2);
    }

    /// R40 (part): with --features dev-escape, DevEscape cancels a block younger than 5 minutes
    /// and leaves an older one running.
    #[cfg(feature = "dev-escape")]
    #[test]
    fn r40_no_escape_past_5_minutes() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("l1", &["/home/u/ide"]));
            st.lists.push(block_list("check-lb", &["/opt/games/game"]));
            // Two long blocks: one started 4 minutes ago, one 6 minutes ago.
            st.schedules
                .push(at_schedule("young", "l1", T0 - 4 * MIN, T0 + 26 * MIN));
            st.schedules
                .push(at_schedule("old", "check-lb", T0 - 6 * MIN, T0 + 24 * MIN));
        });
        let mut e = engine_with(&dir, BOOT1, vec![proc(31, "/opt/games/game")]);
        anchor_now(&mut e, T0);

        assert_eq!(handle(&mut e, Request::DevEscape), Response::Ok);
        let young = e
            .state
            .schedules
            .iter()
            .find(|s| s.id == "young")
            .expect("the young block");
        let old = e
            .state
            .schedules
            .iter()
            .find(|s| s.id == "old")
            .expect("the old block");
        assert!(young.cancelled);
        assert!(!old.cancelled);

        // The old block still enforces.
        e.tick();
        assert_eq!(e.platform.killed, vec![31]);
    }

    /// The engine on a seeded store, Linux platform, ready for an anchor.
    fn engine_with(
        dir: &std::path::Path,
        boot: &str,
        procs: Vec<ProcessInfo>,
    ) -> Engine<FakePlatform> {
        let (store, load) = testutil::open_store(dir);
        assert!(matches!(load, LoadResult::Loaded(_)));
        Engine::new(linux_platform(boot, procs), store, load, testutil::INSTALL)
    }

    // ---- RT6W-03 (RT6W-07, RT7W-01): the service backfills entry identities ----

    /// The lower-case hex sha-256 of a file, what lockdown_client::app_entry stores.
    fn sha_of(path: &std::path::Path) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(std::fs::read(path).expect("read the file")))
    }

    /// An entry as an import or a hand-edit can bring it: nothing but the path and name.
    fn entry_for(path: &std::path::Path, name: &str) -> AppEntry {
        AppEntry {
            path: path.to_string_lossy().into_owned(),
            name: name.to_string(),
            original_filename: None,
            product_name: None,
            sha256: None,
            size: None,
            signer: None,
        }
    }

    /// A Block list created with a hash-less, size-less entry stores the real sha256 and
    /// size from the file, with the given path and name kept (RT6W-03). Since 24 Nov 2026
    /// the only block list is the Health check's own ("check-" id), so these tests use one.
    #[test]
    fn rt6w03_create_list_backfills_hash_and_size() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let file = tmp.path().join("kg.exe");
        std::fs::write(&file, b"lockdown backfill bytes").expect("written");
        save_seed(&dir, |_st| {});
        let mut list = block_list("check-lb", &[]);
        list.apps = vec![entry_for(&file, "kg.exe")];
        let mut e = engine_with(&dir, BOOT1, vec![]);

        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::CreateList { list },
                },
            ),
            Response::Ok
        );
        let stored = &e.state.lists[0].apps[0];
        assert_eq!(
            stored.path,
            file.display().to_string(),
            "the given path stays"
        );
        assert_eq!(stored.name, "kg.exe", "the given name stays");
        assert_eq!(stored.sha256.as_deref(), Some(sha_of(&file).as_str()));
        assert_eq!(
            stored.size,
            Some(std::fs::metadata(&file).expect("exists").len())
        );
    }

    /// On UpdateList an entry at a stored path keeps the STORED entry whole, so the
    /// stricter-only check on the active list passes even when the carried entry lost its
    /// hash (RT6W-03); a new app whose file exists gets its identity from the file.
    #[test]
    fn rt6w03_update_list_keeps_stored_entry_and_backfills_new_app() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let game = tmp.path().join("game.exe");
        std::fs::write(&game, b"game bytes").expect("written");

        // The stored entry is full, and the list is in use by an active block.
        let mut stored = entry_for(&game, "game.exe");
        stored.sha256 = Some("stored-sha-0123456789abcdef".to_string());
        stored.size = Some(12345);
        save_seed(&dir, |st| {
            let mut l = block_list("check-lb", &[]);
            l.apps = vec![stored.clone()];
            st.lists.push(l);
            st.schedules
                .push(at_schedule("s1", "check-lb", T0, T0 + 10 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![]);
        anchor_now(&mut e, T0);

        // The update carries the same game path with its hash lost, plus one new real app.
        let friend = tmp.path().join("friend.exe");
        std::fs::write(&friend, b"friend bytes").expect("written");
        let mut updated = block_list("check-lb", &[]);
        updated.apps = vec![
            entry_for(&game, "game.exe"),
            entry_for(&friend, "friend.exe"),
        ];

        // Before the fix the hash-less carried entry failed the whole-entry stricter check
        // (Locked); keeping the stored entry at its path is what lets a real edit through.
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::UpdateList { list: updated },
                },
            ),
            Response::Ok
        );
        let now_stored = e
            .state
            .lists
            .iter()
            .find(|l| l.id == "check-lb")
            .expect("the list is stored");
        assert_eq!(
            now_stored.apps[0], stored,
            "the stored entry stays unchanged"
        );
        assert_eq!(
            now_stored.apps[1].sha256.as_deref(),
            Some(sha_of(&friend).as_str()),
            "the new app gets its sha from its file"
        );
        assert_eq!(
            now_stored.apps[1].size,
            Some(std::fs::metadata(&friend).expect("exists").len())
        );
    }

    /// A file identity as the fake reader gives it.
    fn read_as(path: &str) -> AppEntry {
        AppEntry {
            path: path.to_string(),
            name: "read-name".to_string(),
            original_filename: None,
            product_name: None,
            sha256: Some("fake-sha".to_string()),
            size: Some(7),
            signer: None,
        }
    }

    /// R34 addendum (service.txt finding 2): a Change that backfills an entry reads (hashes)
    /// its file while the engine lock is FREE, so the tick and the window reports never wait
    /// for a multi-GB hash. The reader checks the lock while it runs; before the fix the pipe
    /// handler held the engine for the whole Change, hash included.
    #[test]
    fn r34_backfill_hashes_outside_the_engine_lock() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |_st| {});
        let engine = std::sync::Mutex::new(engine_with(&dir, BOOT1, vec![]));
        let lock = || engine.lock().expect("not poisoned");
        let reads = std::cell::Cell::new(0);
        let read = |path: &str| -> Result<AppEntry, ()> {
            reads.set(reads.get() + 1);
            // Another thread (the tick, a ReportWindows) could take the engine now.
            let free = engine.try_lock().is_ok();
            assert!(free, "the engine is locked while the file is read");
            Ok(read_as(path))
        };
        let mut list = block_list("check-lb", &[]);
        list.apps = vec![AppEntry {
            name: "big-game".to_string(),
            sha256: None,
            size: None,
            ..read_as("/opt/games/big-game")
        }];
        let r = handle_shared_with(
            lock,
            Request::Change {
                change: Change::CreateList { list },
            },
            &Caller::default(),
            &read,
        );
        assert_eq!(r, Response::Ok);
        assert_eq!(reads.get(), 1, "the file was read once");
        let e = engine.lock().expect("not poisoned");
        let stored = &e.state.lists[0].apps[0];
        assert_eq!(stored.sha256.as_deref(), Some("fake-sha"));
        assert_eq!(stored.size, Some(7));
        assert_eq!(stored.name, "big-game", "the given name stays");
    }

    /// R34 addendum, re-validation: the backfill keeps the stored entries it saw; when
    /// another request changes the stored list while the files are read (the lock is free
    /// then), the change is backfilled again against the new stored list, so a stored entry
    /// at the same path still wins (RT6W-03), exactly as under one lock.
    #[test]
    fn r34_backfill_revalidates_when_the_list_changed_meanwhile() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(block_list("check-lb", &[]));
        });
        let engine = std::sync::Mutex::new(engine_with(&dir, BOOT1, vec![]));
        let lock = || engine.lock().expect("not poisoned");
        let stored_meanwhile = AppEntry {
            sha256: Some("stored-sha".to_string()),
            size: Some(99),
            ..read_as("/opt/games/game")
        };
        let reads = std::cell::Cell::new(0);
        let read = |path: &str| -> Result<AppEntry, ()> {
            reads.set(reads.get() + 1);
            // Another request stores an entry at this path while the file is read.
            let mut e = engine.try_lock().expect("the engine is free while reading");
            e.state.lists[0].apps = vec![stored_meanwhile.clone()];
            Ok(read_as(path))
        };
        let mut list = block_list("check-lb", &[]);
        list.apps = vec![AppEntry {
            sha256: None,
            size: None,
            ..read_as("/opt/games/game")
        }];
        let r = handle_shared_with(
            lock,
            Request::Change {
                change: Change::UpdateList { list },
            },
            &Caller::default(),
            &read,
        );
        assert_eq!(r, Response::Ok);
        assert_eq!(reads.get(), 1, "the second pass keeps the stored entry");
        let e = engine.lock().expect("not poisoned");
        assert_eq!(e.state.lists[0].apps, vec![stored_meanwhile]);
    }

    /// R34 addendum: a missing or unreadable file still refuses a new block entry on the
    /// shared path (RT8W-02 fail closed), and nothing is stored.
    #[test]
    fn r34_shared_backfill_refuses_an_unreadable_file() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |_st| {});
        let engine = std::sync::Mutex::new(engine_with(&dir, BOOT1, vec![]));
        let missing = tmp.path().join("gone.exe");
        let mut list = block_list("check-lb", &[]);
        list.apps = vec![entry_for(&missing, "gone.exe")];
        let r = handle_shared(
            || engine.lock().expect("not poisoned"),
            Request::Change {
                change: Change::CreateList { list },
            },
        );
        assert_eq!(
            r,
            Response::Error {
                message: cannot_read(&missing.to_string_lossy()),
            }
        );
        assert!(engine.lock().expect("not poisoned").state.lists.is_empty());
    }

    /// An AllowChrome entry stores the sha and size of the real Chrome file (RT6W-07,
    /// RT7W-01), so an allowed user-writable Chrome comes to pass.
    #[test]
    fn rt6w03_allow_chrome_backfills_the_sha() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let chrome = tmp.path().join("chrome.exe");
        std::fs::write(&chrome, b"chrome bytes").expect("written");
        save_seed(&dir, |_st| {});
        let mut e = engine_with(&dir, BOOT1, vec![]);
        anchor_now(&mut e, T0);

        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::AllowChrome {
                        entry: entry_for(&chrome, "chrome.exe"),
                    },
                },
            ),
            Response::Ok
        );
        let stored = &e.state.settings.chrome_allowed[0];
        assert_eq!(
            stored.path,
            chrome.display().to_string(),
            "the given path stays"
        );
        assert_eq!(stored.name, "chrome.exe", "the given name stays");
        assert_eq!(stored.sha256.as_deref(), Some(sha_of(&chrome).as_str()));
        assert_eq!(
            stored.size,
            Some(std::fs::metadata(&chrome).expect("exists").len())
        );
    }

    // ---- RT8W-02, RT8L-01: a block entry Lockdown cannot identify is refused ----

    fn cannot_read_message(path: &std::path::Path) -> Response {
        Response::Error {
            message: format!(
                "Lockdown cannot read {}. Add the app when its file is there.",
                path.display()
            ),
        }
    }

    /// The file is there but does not open (chmod 000, the red-team case RT8L-01): the whole
    /// CreateList change is refused, the message names the path, and nothing is stored.
    /// Skipped on root, which reads every file: the case does not exist for root.
    #[test]
    #[cfg(target_os = "linux")]
    fn rt8l_01_create_list_refuses_a_file_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("rt8l_01: root reads every file; the refusal case does not exist, skipping");
            return;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let file = tmp.path().join("kg.exe");
        std::fs::write(&file, b"unreadable bytes").expect("written");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))
            .expect("the chmod works");
        // One list is stored before; the refusal must store nothing more.
        save_seed(&dir, |st| {
            st.lists.push(allow_list("la", &["/home/u/ide"]));
        });
        let mut e = engine_with(&dir, BOOT1, vec![]);

        let mut list = block_list("check-lb", &[]);
        list.apps = vec![entry_for(&file, "kg.exe")];
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::CreateList { list },
                },
            ),
            cannot_read_message(&file)
        );
        assert_eq!(e.state.lists.len(), 1, "only the stored list is left");
    }

    /// A path that is no file at all: the same refusal (fail closed on any unreadable file,
    /// RT8L-01), and nothing is stored. Runs on both platforms.
    #[test]
    fn rt8l_01_create_list_refuses_a_file_that_is_not_there() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        save_seed(&dir, |st| {
            st.lists.push(allow_list("la", &["/home/u/ide"]));
        });
        let mut e = engine_with(&dir, BOOT1, vec![]);
        let gone = tmp.path().join("gone.exe");

        let mut list = block_list("check-lb", &[]);
        list.apps = vec![entry_for(&gone, "gone.exe")];
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::CreateList { list },
                },
            ),
            cannot_read_message(&gone)
        );
        assert_eq!(
            e.state.lists.len(),
            1,
            "only the stored list is left, no list was stored"
        );
    }

    /// On UpdateList a NEW entry (no stored path) whose file cannot be read refuses the whole
    /// change; the stored list stays as it is (the stored entry is kept whole).
    #[test]
    fn rt8l_01_update_list_refuses_a_new_entry_it_cannot_read() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let game = tmp.path().join("game.exe");
        std::fs::write(&game, b"game bytes").expect("written");
        let stored = {
            let mut stored = entry_for(&game, "game.exe");
            stored.sha256 = Some("stored-sha-0123456789abcdef".to_string());
            stored.size = Some(12345);
            stored
        };
        save_seed(&dir, |st| {
            let mut l = block_list("check-lb", &[]);
            l.apps = vec![stored.clone()];
            st.lists.push(l);
            st.schedules
                .push(at_schedule("s1", "check-lb", T0, T0 + 10 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![]);
        anchor_now(&mut e, T0);
        let gone = tmp.path().join("gone.exe");

        let mut updated = block_list("check-lb", &[]);
        updated.apps = vec![entry_for(&game, "game.exe"), entry_for(&gone, "gone.exe")];
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::UpdateList { list: updated },
                },
            ),
            cannot_read_message(&gone)
        );
        let now_stored = e
            .state
            .lists
            .iter()
            .find(|l| l.id == "check-lb")
            .expect("the list");
        assert_eq!(
            now_stored.apps,
            vec![stored],
            "the stored entry stays whole, nothing new is stored"
        );
    }

    /// Entries already stored stay as they are: the update carries a stored path whose file
    /// was deleted, the stored entry wins without any file read, and the change goes through.
    #[test]
    fn rt8l_01_update_list_keeps_the_stored_entry_whose_file_is_gone() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let game = tmp.path().join("game.exe");
        std::fs::write(&game, b"game bytes").expect("written");
        let stored = {
            let mut stored = entry_for(&game, "game.exe");
            stored.sha256 = Some("stored-sha-0123456789abcdef".to_string());
            stored.size = Some(12345);
            stored
        };
        save_seed(&dir, |st| {
            let mut l = block_list("check-lb", &[]);
            l.apps = vec![stored.clone()];
            st.lists.push(l);
            st.schedules
                .push(at_schedule("s1", "check-lb", T0, T0 + 10 * MIN));
            st.last_trusted = Some(T0);
        });
        let mut e = engine_with(&dir, BOOT1, vec![]);
        anchor_now(&mut e, T0);
        std::fs::remove_file(&game).expect("the file is gone");

        let mut updated = block_list("check-lb", &[]);
        updated.apps = vec![entry_for(&game, "game.exe")];
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::UpdateList { list: updated },
                },
            ),
            Response::Ok
        );
        let now_stored = e
            .state
            .lists
            .iter()
            .find(|l| l.id == "check-lb")
            .expect("the list");
        assert_eq!(
            now_stored.apps,
            vec![stored],
            "the stored entry is untouched, never re-read from its gone file"
        );
    }

    /// AllowChrome with a file that cannot be read (chmod 000): the change is refused, so an
    /// allowed user-writable Chrome is never stored blind (RT6W-07, RT7W-01).
    #[test]
    #[cfg(target_os = "linux")]
    fn rt8l_01_allow_chrome_refuses_a_file_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("rt8l_01: root reads every file; the refusal case does not exist, skipping");
            return;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let chrome = tmp.path().join("chrome.exe");
        std::fs::write(&chrome, b"chrome bytes").expect("written");
        std::fs::set_permissions(&chrome, std::fs::Permissions::from_mode(0o000))
            .expect("the chmod works");
        save_seed(&dir, |_st| {});
        let mut e = engine_with(&dir, BOOT1, vec![]);
        anchor_now(&mut e, T0);

        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::AllowChrome {
                        entry: entry_for(&chrome, "chrome.exe"),
                    },
                },
            ),
            cannot_read_message(&chrome)
        );
        assert!(
            e.state.settings.chrome_allowed.is_empty(),
            "nothing is stored"
        );
    }

    /// Allow-list entries are not affected: an unreadable file on an allow list is accepted
    /// and stored as it was given (the enforcement rules for allow entries are older work).
    #[test]
    #[cfg(target_os = "linux")]
    fn rt8l_01_allow_list_entries_are_not_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("rt8l_01: root reads every file; the case does not exist, skipping");
            return;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        let file = tmp.path().join("ide");
        std::fs::write(&file, b"ide bytes").expect("written");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))
            .expect("the chmod works");
        save_seed(&dir, |_st| {});
        let mut e = engine_with(&dir, BOOT1, vec![]);
        anchor_now(&mut e, T0);

        let given = entry_for(&file, "ide");
        let want = given.clone();
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::CreateList {
                        list: {
                            let mut l = allow_list("la", &[]);
                            l.apps = vec![given];
                            l
                        },
                    },
                },
            ),
            Response::Ok
        );
        let list = e
            .state
            .lists
            .iter()
            .find(|l| l.id == "la")
            .expect("the list");
        // The given entry: name, no sha, as it came (allow entries are never backfilled).
        assert_eq!(list.apps, vec![want]);
        assert!(list.apps[0].sha256.is_none());
    }

    /// RT7L-03: ending a test-mode block is not a loosening, so a tampered engine accepts
    /// a CancelTest even though it refuses every other loosening change.
    #[test]
    fn rt7l_03_tampered_engine_accepts_cancel_test() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        // A tampered engine starts from the empty default state (R35), so no seeded list
        // survives the corruption: the list is created on the engine itself, a stricter
        // change it accepts, the way r35_tamper_evident_state does with l2.
        save_seed(&dir, |_| {});
        // Both state copies bad: the engine comes up marked tampered (R35).
        corrupted(&dir.join("state.lds"));
        corrupted(&dir.join("state.bak.lds"));
        let (store, load) = open_store(&dir);
        assert!(matches!(load, LoadResult::Tampered));
        let mut e = Engine::new(linux_platform(BOOT1, Vec::new()), store, load, INSTALL);
        assert!(e.status().tampered);
        anchor_now(&mut e, T0);

        // CreateList is stricter, so the tampered engine takes it and the test block has
        // a list to run on.
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::CreateList {
                        list: allow_list("l1", &["/home/u/ide"]),
                    },
                },
            ),
            Response::Ok
        );

        // A test block still starts while tampered, and it can still be cancelled:
        // cancelling a test cannot loosen anything below it.
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::StartTest {
                        list_id: "l1".to_string(),
                        minutes: 5,
                        id: "tst".to_string(),
                    },
                },
            ),
            Response::Ok
        );
        assert_eq!(
            handle(
                &mut e,
                Request::Change {
                    change: Change::CancelTest {
                        id: "tst".to_string(),
                    },
                },
            ),
            Response::Ok
        );
        // A cancelled test block never enforces.
        e.tick();
        assert_eq!(e.platform.killed, Vec::<u32>::new());
    }
}
