//! T23: the `lockdownd` binary end to end on Linux, dev-escape build
//! (R1, R2, R12, R25, R28, R29, R30, R31).
//!
//! Each test starts `lockdownd run` as a child with the state and run dirs pointed at temp
//! folders, talks to it through the same pipe the UI uses, and keeps every fixture under the
//! Linux fixture folder `/var/lib/lockdown-test/fixtures/`, which is the only place a
//! dev-escape build ever acts (R47, docs/DECISIONS.md). The daemon runs as the test user, so
//! it only ever sees and kills the test's own processes.
//!
//! The fixture app is a copy of `/bin/sleep` run as `<copy> 300`. The copy carries the file
//! name appended to the copied bytes: a blocklist entry also matches by SHA-256 (R43), so two
//! byte-identical copies would be the same app by hash. Appended bytes are ignored by the
//! ELF loader, so the copy still runs, and every fixture has a hash of its own.
//!
//! Every block is a StartTest or StartNow of 5 minutes (the dev cap, R40) and is cancelled
//! before the test ends; guards with `Drop` clean up on every outcome: the daemon, the fixture
//! processes, the fixture folder, and (r25) the system clock of the VM.

#![cfg(all(target_os = "linux", feature = "dev-escape"))]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use lockdown_client::Client;
use lockdown_core::ipc::{Request, Response, Status};
use lockdown_core::lock::Change;
use lockdown_core::model::{AppEntry, AppList, BlockAction, ListKind, Settings};

/// The Linux fixture folder the dev-escape scope points at (R47, docs/DECISIONS.md).
const FIXTURE_ROOT: &str = "/var/lib/lockdown-test/fixtures";
/// How long the tests wait for the daemon's trusted time (the VM needs its NTP answer).
const TIME_LIMIT: Duration = Duration::from_secs(60);
/// How long the tests wait for the socket to appear after the daemon starts.
const SOCKET_LIMIT: Duration = Duration::from_secs(15);
/// A blocked app must be dead within this time (the task's bound).
const KILL_LIMIT: Duration = Duration::from_secs(3);
/// A kept app must stay alive for this long (the task's bound).
const STAY_LIMIT: Duration = Duration::from_secs(3);

// ---------------------------------------------------------------- the tests

/// R1: while an allowlist block is active, the listed app runs and every other app is blocked.
#[test]
fn r01_allowlist_blocks_other_apps() {
    let _fixture = FixtureGuard::new("r01");
    let state = DirGuard::at("r01-state");
    let run = DirGuard::at("r01-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    // Fixture A on the allow list; fixture B in another folder with another name.
    let app_a = fixture_copy("app-a", "allowed-a");
    let app_b = fixture_copy("app-b", "other-b");
    let mut kids = Children::default();

    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "r01l".to_string(),
                name: "t23 allow".to_string(),
                kind: ListKind::Allow,
                apps: vec![app_entry_of(&app_a)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "r01l".to_string(),
            minutes: 5,
            id: "r01t".to_string(),
        },
    );

    let a = kids.spawn(&app_a);
    assert!(
        !exits_within(kids.child(a), STAY_LIMIT),
        "the app on the allow list must keep running (R1)"
    );
    let b = kids.spawn(&app_b);
    assert!(
        exits_within(kids.child(b), KILL_LIMIT),
        "an app not on the allow list must be killed within 3 s (R1)"
    );

    ok(
        &mut client,
        Change::CancelTest {
            id: "r01t".to_string(),
        },
    );
    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// R2: while a blocklist block is active, the listed app is blocked and every other app runs.
#[test]
fn r02_blocklist_allows_other_apps() {
    let _fixture = FixtureGuard::new("r02");
    let state = DirGuard::at("r02-state");
    let run = DirGuard::at("r02-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    let app_a = fixture_copy("app-a", "blocked-a");
    let app_b = fixture_copy("app-b", "other-b");
    let mut kids = Children::default();

    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "check-r02l".to_string(),
                name: "t23 block".to_string(),
                kind: ListKind::Block,
                apps: vec![app_entry_of(&app_a)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "check-r02l".to_string(),
            minutes: 5,
            id: "r02t".to_string(),
        },
    );

    let a = kids.spawn(&app_a);
    assert!(
        exits_within(kids.child(a), KILL_LIMIT),
        "the app on the block list must be killed within 3 s (R2)"
    );
    let b = kids.spawn(&app_b);
    assert!(
        !exits_within(kids.child(b), STAY_LIMIT),
        "an app not on the block list must keep running (R2)"
    );

    ok(
        &mut client,
        Change::CancelTest {
            id: "r02t".to_string(),
        },
    );
    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// RTF5 (RT3-02 + RT3-03 + RT3-04 live): a blocked script renamed to another file name
/// (a hard link, byte-identical) is still killed when a host that is no longer
/// recognized (a patched dash copy) names it on its command line: the arg files of the
/// process carry the file's path and sha, and the block rule reads them (R2, R43).
#[test]
fn r02_blocked_script_by_arg_files_killed() {
    let _fixture = FixtureGuard::new("rtf5");
    let state = DirGuard::at("rtf5-state");
    let run = DirGuard::at("rtf5-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    // The blocked script file. Its run must keep the host busy, so that the assert
    // below proves a kill and never a self-exit.
    let dir = PathBuf::from(FIXTURE_ROOT).join("rtf5");
    let script = dir.join("script.sh");
    fs::write(&script, "#!/bin/sh\nsleep 300\n").expect("the blocked script writes");
    // The hard link is the same file under a new name: one inode, same bytes, same SHA.
    let renamed = dir.join("renamed.sh");
    fs::hard_link(&script, &renamed).expect("hard-linking the blocked script works");
    // RT6W-04: a blocklist entry groups its whole private folder on the block side, so
    // the host copy must live in a SIBLING folder, outside the entry's folder: the
    // arg files of the command line must remain the only rule that can catch it.
    // A byte copy of dash with one appended byte: its sha is outside the hosts hashed
    // at start, its name is no host name, so only the arg files can see the script.
    let host_dir = PathBuf::from(FIXTURE_ROOT).join("rtf5-host");
    fs::create_dir_all(&host_dir).expect("the host folder is creatable");
    let patched = host_dir.join("patched");
    fs::copy(dash_bin(), &patched).expect("copying dash works");
    let mut marked = fs::OpenOptions::new()
        .append(true)
        .open(&patched)
        .expect("the patched copy opens");
    marked.write_all(b"\xff").expect("one appended byte works");
    drop(marked);

    let mut kids = Children::default();
    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "check-rtf5l".to_string(),
                name: "t23 rtf5 arg files".to_string(),
                kind: ListKind::Block,
                apps: vec![app_entry_of(&script)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "check-rtf5l".to_string(),
            minutes: 5,
            id: "rtf5t".to_string(),
        },
    );

    // `patched -o vi renamed.sh`: -o has its value in the next word, and the script
    // carries only its new name; the sha of the arg file matches the entry (RT3-02).
    let host = kids.spawn_args(&patched, &["-o", "vi", renamed.to_str().unwrap()]);
    assert!(
        exits_within(kids.child(host), KILL_LIMIT),
        "the renamed blocked script named on the command line must cost the host its life"
    );

    // Control: the same patched host, running nothing, is left alone while the block is on.
    let idle = kids.spawn_args(&patched, &["-c", "sleep 300"]);
    assert!(
        !exits_within(kids.child(idle), STAY_LIMIT),
        "the patched host without a named blocked file must keep running (no over-kill)"
    );

    ok(
        &mut client,
        Change::CancelTest {
            id: "rtf5t".to_string(),
        },
    );
    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// RTF8 (RT4L-02): the interpreter takes the blocked file's path from its environment
/// (BASH_ENV), so no command line names it and every command-line rule is blind to the
/// run. The service reads the watched environment values as extra arg-file candidates:
/// the renamed copy of the blocked script (same bytes, so the same sha and size as the
/// entry) is matched through the size-gated hash channel and the host is killed
/// (R2, R43; the entry carries path, sha and size).
#[test]
fn rtf8_blocked_script_by_env_killed() {
    let _fixture = FixtureGuard::new("rtf8");
    let state = DirGuard::at("rtf8-state");
    let run = DirGuard::at("rtf8-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    let dir = PathBuf::from(FIXTURE_ROOT).join("rtf8");
    let script = dir.join("script.sh");
    fs::write(&script, "#!/bin/sh\nsleep 300\n").expect("the blocked script writes");
    // The renamed copy: a different file with the same bytes, so the same SHA and
    // size; the block entry names the original by path, sha and size.
    let renamed = dir.join("renamed.sh");
    fs::copy(&script, &renamed).expect("copying the blocked script works");
    // The host copy sits in a SIBLING folder, outside the entry's folder, so the
    // block-side folder grouping (RT6W-04) can never catch it: only the watched
    // environment value can (RT4L-02). The dev scope still sees it (R47).
    let host_dir = PathBuf::from(FIXTURE_ROOT).join("rtf8-host");
    fs::create_dir_all(&host_dir).expect("the host folder is creatable");
    let bash = host_dir.join("host-bash");
    fs::copy(bash_bin(), &bash).expect("copying bash works");

    let mut kids = Children::default();
    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "check-rtf8l".to_string(),
                name: "t23 rtf8 env".to_string(),
                kind: ListKind::Block,
                apps: vec![app_entry_of(&script)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "check-rtf8l".to_string(),
            minutes: 5,
            id: "rtf8t".to_string(),
        },
    );

    // `bash -c "sleep 60; sleep 60"` with BASH_ENV=renamed.sh: bash sources that file
    // first, whose `sleep 300` keeps it alive as the fixture path long enough for the
    // kill; the blocked file's path rides in no command line argument. Two `-c`
    // commands, because a single simple one makes bash exec-optimize itself into
    // /usr/bin/sleep at once (bash 5.2), out of the scope before the daemon ever sees
    // a fixture process.
    let host = kids.spawn_env(
        &bash,
        &["-c", "sleep 60; sleep 60"],
        &[("BASH_ENV", renamed.to_str().unwrap())],
    );
    assert!(
        exits_within(kids.child(host), KILL_LIMIT),
        "the interpreter pointed at the blocked file through BASH_ENV must be \
         killed within 3 s (RT4L-02)"
    );

    ok(
        &mut client,
        Change::CancelTest {
            id: "rtf8t".to_string(),
        },
    );
    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// R12: the Close action stops a blocked app. Linux reports no windows (v1), so the Minimize
/// half of the setting has no Linux case; the Windows file covers it.
#[test]
fn r12_minimize_or_close() {
    let _fixture = FixtureGuard::new("r12");
    let state = DirGuard::at("r12-state");
    let run = DirGuard::at("r12-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    let app = fixture_copy("app", "blocked-app");
    let mut kids = Children::default();

    // Pin the Close action while nothing is locked (R12).
    ok(
        &mut client,
        Change::UpdateSettings {
            settings: Settings {
                action: BlockAction::Close,
                ..Settings::default()
            },
        },
    );
    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "check-r12l".to_string(),
                name: "t23 close".to_string(),
                kind: ListKind::Block,
                apps: vec![app_entry_of(&app)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "check-r12l".to_string(),
            minutes: 5,
            id: "r12t".to_string(),
        },
    );

    // The blocked app has no window on Linux, so Close must stop it (R12).
    let a = kids.spawn(&app);
    assert!(
        exits_within(kids.child(a), KILL_LIMIT),
        "the Close action must stop the windowless blocked app (R12)"
    );

    ok(
        &mut client,
        Change::CancelTest {
            id: "r12t".to_string(),
        },
    );
    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// R30: every process of the app dies together, and a helper exe in the same private folder
/// counts as the same app for an allowlist entry.
#[test]
fn r30_multiprocess_and_no_window() {
    let _fixture = FixtureGuard::new("r30");
    let state = DirGuard::at("r30-state");
    let run = DirGuard::at("r30-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    let mut kids = Children::default();

    // Part 1: a blocklist on one fixture in its own private folder; three copies of it run at
    // once, and all of them die within 3 s.
    let app1 = fixture_copy("app1", "app1-main");
    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "check-r30b".to_string(),
                name: "t23 block app1".to_string(),
                kind: ListKind::Block,
                apps: vec![app_entry_of(&app1)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "check-r30b".to_string(),
            minutes: 5,
            id: "r30t1".to_string(),
        },
    );
    let mut copies: Vec<usize> = Vec::new();
    for _ in 0..3 {
        copies.push(kids.spawn(&app1));
    }
    for index in copies {
        assert!(
            exits_within(kids.child(index), KILL_LIMIT),
            "every process of the blocked app must die within 3 s (R30)"
        );
    }
    ok(
        &mut client,
        Change::CancelTest {
            id: "r30t1".to_string(),
        },
    );

    // Part 2 (R30 helpers, decision of 19 Nov after red-team RT1-01): the allowlist names
    // fixtures/app2/main only. The folder is the user's own, so a second exe there is NOT the
    // same app: it is closed. (A helper in a protected folder is allowed; the core test
    // r30_helper_in_protected_folder_allowed covers that case.)
    let main = fixture_copy("app2", "main");
    let helper = fixture_copy("app2", "helper");
    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "r30a".to_string(),
                name: "t23 allow app2".to_string(),
                kind: ListKind::Allow,
                apps: vec![app_entry_of(&main)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "r30a".to_string(),
            minutes: 5,
            id: "r30t2".to_string(),
        },
    );
    let main_child = kids.spawn(&main);
    assert!(
        !exits_within(kids.child(main_child), STAY_LIMIT),
        "the listed app must keep running (R30)"
    );
    let helper_child = kids.spawn(&helper);
    assert!(
        exits_within(kids.child(helper_child), KILL_LIMIT),
        "a second exe in a user-writable folder must be closed (R30, RT1-01)"
    );

    ok(
        &mut client,
        Change::CancelTest {
            id: "r30t2".to_string(),
        },
    );
    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// R29: a fixture the rules recognize as Chrome is blocked even when Chrome is not on the
/// list. On Linux the rules see the file name only (chrome.rs), so the fixtures are copies
/// named `chrome` in two different folders (a renamed copy without a Chrome PE name or a
/// Chrome hash is not recognizable on Linux, where no PE names exist).
#[test]
fn r29_chrome_copies_blocked() {
    let _fixture = FixtureGuard::new("r29");
    let state = DirGuard::at("r29-state");
    let run = DirGuard::at("r29-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    let chrome_a = fixture_copy("chrome-a", "chrome");
    let chrome_b = fixture_copy("chrome-b", "chrome");
    let plain = fixture_copy("allow", "allowed-app");
    let mut kids = Children::default();

    // An allowlist that does not name either chrome copy.
    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "r29l".to_string(),
                name: "t23 no chrome".to_string(),
                kind: ListKind::Allow,
                apps: vec![app_entry_of(&plain)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "r29l".to_string(),
            minutes: 5,
            id: "r29t".to_string(),
        },
    );

    let plain_child = kids.spawn(&plain);
    assert!(
        !exits_within(kids.child(plain_child), STAY_LIMIT),
        "the listed app must keep running (R29)"
    );
    let a = kids.spawn(&chrome_a);
    assert!(
        exits_within(kids.child(a), KILL_LIMIT),
        "a chrome-named copy must be killed within 3 s (R29)"
    );
    let b = kids.spawn(&chrome_b);
    assert!(
        exits_within(kids.child(b), KILL_LIMIT),
        "a second chrome copy in another folder must be killed too (R29)"
    );

    ok(
        &mut client,
        Change::CancelTest {
            id: "r29t".to_string(),
        },
    );
    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// R28: Chrome is blocked in every list until that exact install is allowed in settings while
/// no block runs. The allowlist names the chrome copy, but with `chrome_allowed` empty it is
/// still killed; after `AllowChrome` with its exact path, it runs, and another copy (another
/// path) is still killed.
#[test]
fn r28_chrome_blocked_by_default() {
    let _fixture = FixtureGuard::new("r28");
    let state = DirGuard::at("r28-state");
    let run = DirGuard::at("r28-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    let chrome = fixture_copy("chrome", "chrome");
    let other = fixture_copy("chrome-other", "chrome");
    let mut kids = Children::default();

    // An allowlist that names the chrome copy itself.
    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "r28l".to_string(),
                name: "t23 with chrome".to_string(),
                kind: ListKind::Allow,
                apps: vec![app_entry_of(&chrome)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "r28l".to_string(),
            minutes: 5,
            id: "r28t".to_string(),
        },
    );
    let a = kids.spawn(&chrome);
    assert!(
        exits_within(kids.child(a), KILL_LIMIT),
        "a Chrome copy on the list must still be killed while chrome_allowed is empty (R28)"
    );
    ok(
        &mut client,
        Change::CancelTest {
            id: "r28t".to_string(),
        },
    );

    // No block runs now (the only one was cancelled): allow this exact install (R28).
    ok(
        &mut client,
        Change::AllowChrome {
            entry: app_entry_of(&chrome),
        },
    );
    ok(
        &mut client,
        Change::StartTest {
            list_id: "r28l".to_string(),
            minutes: 5,
            id: "r28t2".to_string(),
        },
    );
    let allowed = kids.spawn(&chrome);
    assert!(
        !exits_within(kids.child(allowed), STAY_LIMIT),
        "the allowed Chrome install must keep running (R28)"
    );
    let other_child = kids.spawn(&other);
    assert!(
        exits_within(kids.child(other_child), KILL_LIMIT),
        "another Chrome copy at another path must still be killed (R28, exact install)"
    );

    ok(
        &mut client,
        Change::CancelTest {
            id: "r28t2".to_string(),
        },
    );
    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// R31: a test-mode block can be cancelled; a normal block refuses CancelTest; the dev escape
/// ends the young normal block again.
#[test]
fn r31_test_mode_cancel() {
    let _fixture = FixtureGuard::new("r31");
    let state = DirGuard::at("r31-state");
    let run = DirGuard::at("r31-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    let app = fixture_copy("app", "blocked-app");
    let allowed = fixture_copy("allowed", "allowed-app");
    let mut kids = Children::default();

    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "r31l".to_string(),
                name: "t23 test".to_string(),
                kind: ListKind::Allow,
                apps: vec![app_entry_of(&allowed)],
            },
        },
    );

    // Part 1: StartTest enforces, CancelTest frees the apps (R31).
    ok(
        &mut client,
        Change::StartTest {
            list_id: "r31l".to_string(),
            minutes: 5,
            id: "r31t".to_string(),
        },
    );
    let a = kids.spawn(&app);
    assert!(
        exits_within(kids.child(a), KILL_LIMIT),
        "the test-mode block must enforce (R31)"
    );
    ok(
        &mut client,
        Change::CancelTest {
            id: "r31t".to_string(),
        },
    );
    let b = kids.spawn(&app);
    assert!(
        !exits_within(kids.child(b), STAY_LIMIT),
        "after CancelTest a new instance must keep running (R31)"
    );

    // Part 2: CancelTest on a normal block is refused (R31), the block keeps enforcing, and
    // the dev escape ends the young block (R40; also this test's cleanup).
    ok(
        &mut client,
        Change::StartNow {
            list_id: "r31l".to_string(),
            minutes: 5,
            id: "r31s".to_string(),
        },
    );
    let refused = client
        .call(&Request::Change {
            change: Change::CancelTest {
                id: "r31s".to_string(),
            },
        })
        .expect("the service answers");
    assert!(
        matches!(refused, Response::Error { .. }),
        "CancelTest on a normal block must be refused (R31): {refused:?}"
    );
    let c = kids.spawn(&app);
    assert!(
        exits_within(kids.child(c), KILL_LIMIT),
        "the normal block must still enforce after the refused cancel (R31)"
    );
    assert_eq!(
        client
            .call(&Request::DevEscape)
            .expect("the service answers"),
        Response::Ok,
        "the dev escape must end the young normal block"
    );
    let d = kids.spawn(&app);
    assert!(
        !exits_within(kids.child(d), STAY_LIMIT),
        "after the dev escape a new instance must keep running"
    );

    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

/// R25, Linux only: a change of the system clock neither ends a block early nor stops it from
/// enforcing. The VM is a throwaway test machine; the Windows laptop clock is never touched.
/// The block is a StartNow of 5 minutes, so the dev escape ends it at the end (R40).
#[test]
fn r25_clock_change_ignored() {
    let _fixture = FixtureGuard::new("r25");
    let state = DirGuard::at("r25-state");
    let run = DirGuard::at("r25-run");
    let mut daemon = spawn_daemon(&state, &run);
    let mut client = connect_daemon(&run);
    wait_time_ok(&mut client);

    let app = fixture_copy("app", "blocked-app");
    let allowed = fixture_copy("allowed", "allowed-app");
    let mut kids = Children::default();

    ok(
        &mut client,
        Change::CreateList {
            list: AppList {
                id: "r25l".to_string(),
                name: "t23 clock".to_string(),
                kind: ListKind::Allow,
                apps: vec![app_entry_of(&allowed)],
            },
        },
    );
    ok(
        &mut client,
        Change::StartNow {
            list_id: "r25l".to_string(),
            minutes: 5,
            id: "r25s".to_string(),
        },
    );
    let first = kids.spawn(&app);
    assert!(
        exits_within(kids.child(first), KILL_LIMIT),
        "the block must enforce before the clock moves (R25)"
    );

    {
        let mut clock = ClockGuard::new();
        // Two hours ahead: the block must keep enforcing and the status must keep it (R25).
        clock.shift_hours(2);
        thread::sleep(STAY_LIMIT);
        let status = status_of(&mut client);
        assert!(
            status.enforcing_ids.contains(&"r25s".to_string()),
            "the block must still be enforcing with the clock +2 h (R25): {:?}",
            status.enforcing_ids
        );
        let second = kids.spawn(&app);
        assert!(
            exits_within(kids.child(second), KILL_LIMIT),
            "a new instance must still be killed with the clock +2 h (R25)"
        );

        // Back to the real time: the same checks again (R25).
        clock.shift_hours(-2);
        let status = status_of(&mut client);
        assert!(
            status.enforcing_ids.contains(&"r25s".to_string()),
            "the block must still be enforcing with the clock back (R25): {:?}",
            status.enforcing_ids
        );
        let third = kids.spawn(&app);
        assert!(
            exits_within(kids.child(third), KILL_LIMIT),
            "a new instance must still be killed with the clock back (R25)"
        );
    } // The ClockGuard always restores NTP and resyncs, this path or a panic.

    // End the young block with the dev escape; then a new instance runs (cleanup, R40).
    assert_eq!(
        client
            .call(&Request::DevEscape)
            .expect("the service answers"),
        Response::Ok
    );
    let last = kids.spawn(&app);
    assert!(
        !exits_within(kids.child(last), STAY_LIMIT),
        "after the dev escape a new instance must keep running"
    );

    assert!(
        stop_gracefully(&mut daemon),
        "the daemon must exit 0 on SIGTERM"
    );
}

// ---------------------------------------------------------------- helpers

/// One `lockdownd run` child on the given temp dirs, in the dev-escape scope (R47).
fn spawn_daemon(state: &DirGuard, run: &DirGuard) -> DaemonGuard {
    let child = Command::new(env!("CARGO_BIN_EXE_lockdownd"))
        .arg("run")
        .env("LOCKDOWN_STATE_DIR", state.path())
        .env("LOCKDOWN_RUN_DIR", run.path())
        .env("LOCKDOWN_DEV_ESCAPE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("the lockdownd binary starts");
    DaemonGuard(child)
}

/// Wait for the socket, read the token from the run dir, and say hello.
fn connect_daemon(run: &DirGuard) -> Client {
    let socket_path = run.path().join("lockdown.sock");
    let deadline = Instant::now() + SOCKET_LIMIT;
    loop {
        if is_socket(&socket_path) {
            let token = fs::read_to_string(run.path().join("token"))
                .expect("the daemon wrote the token file (R35)");
            if let Ok(client) = Client::connect_at(&socket_path.to_string_lossy(), token.trim()) {
                return client;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the daemon never served {}",
            socket_path.display()
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// Poll the status until trusted time is known; without it StartTest and StartNow fail (R23).
fn wait_time_ok(client: &mut Client) {
    let deadline = Instant::now() + TIME_LIMIT;
    loop {
        match client.call(&Request::GetStatus) {
            Ok(Response::Status { status }) if status.time_ok => return,
            Ok(_) => {}
            Err(e) => panic!("the status call failed: {e}"),
        }
        assert!(
            Instant::now() < deadline,
            "the daemon never got trusted time (R23)"
        );
        thread::sleep(Duration::from_millis(250));
    }
}

/// The full status of the daemon (R34).
fn status_of(client: &mut Client) -> Status {
    match client.call(&Request::GetStatus) {
        Ok(Response::Status { status }) => *status,
        other => panic!("the status call failed: {other:?}"),
    }
}

/// Send one change and require `Ok`.
fn ok(client: &mut Client, change: Change) {
    let what = format!("{change:?}");
    assert_eq!(
        client
            .call(&Request::Change { change })
            .expect("the service answers"),
        Response::Ok,
        "the change {what} must be accepted"
    );
}

/// One `AppEntry` for a fixture file: name and SHA-256 (R43).
fn app_entry_of(path: &Path) -> AppEntry {
    lockdown_client::app_entry(&path.to_string_lossy())
        .expect("the fixture file exists and is readable")
}

/// True when `child` is gone within `limit`.
fn exits_within(child: &mut Child, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait().expect("try_wait works") {
            Some(_status) => return true,
            None if Instant::now() >= deadline => return false,
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// SIGTERM the daemon and wait: run() must exit 0 (R36).
fn stop_gracefully(daemon: &mut DaemonGuard) -> bool {
    // SAFETY: kill sends one signal to the daemon's pid.
    unsafe { libc::kill(daemon.pid() as libc::pid_t, libc::SIGTERM) };
    match daemon.wait() {
        Some(status) => status.code() == Some(0),
        None => false,
    }
}

fn is_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    fs::metadata(path)
        .map(|meta| meta.file_type().is_socket())
        .unwrap_or(false)
}

fn sleep_bin() -> PathBuf {
    if Path::new("/bin/sleep").is_file() {
        PathBuf::from("/bin/sleep")
    } else {
        PathBuf::from("/usr/bin/sleep")
    }
}

/// The dash binary of the test VM: the e2e host of the renamed-script case (RT3-02 uses
/// a hard link; the run goes through a copy of dash, patched with one byte).
fn dash_bin() -> PathBuf {
    if Path::new("/bin/dash").is_file() {
        PathBuf::from("/bin/dash")
    } else {
        PathBuf::from("/usr/bin/dash")
    }
}

/// The bash binary of the test VM: the e2e host of the env case (RTF8 copies it into
/// the fixture folder, so the dev scope sees it; BASH_ENV carries the blocked file).
fn bash_bin() -> PathBuf {
    if Path::new("/bin/bash").is_file() {
        PathBuf::from("/bin/bash")
    } else {
        PathBuf::from("/usr/bin/bash")
    }
}

/// One fixture app: a copy of `/bin/sleep` at `<FIXTURE_ROOT>/<dir>/<name>`, with the name
/// appended to the bytes so no two fixtures share a SHA-256 (R43; see the module comment).
fn fixture_copy(dir: &str, name: &str) -> PathBuf {
    let dir = PathBuf::from(FIXTURE_ROOT).join(dir);
    fs::create_dir_all(&dir).expect("the fixture subfolder is creatable");
    let path = dir.join(name);
    fs::copy(sleep_bin(), &path).expect("copying sleep into the fixture dir works");
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("the fixture copy opens for appending");
    file.write_all(name.as_bytes())
        .expect("marking the copy with its name works");
    path
}

fn user_name() -> String {
    if let Ok(out) = Command::new("id").arg("-un").output() {
        if out.status.success() {
            let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !name.is_empty() {
                return name;
            }
        }
    }
    std::env::var("USER").unwrap_or_else(|_| "ci".to_string())
}

/// A temp folder for the daemon's state or run dir, removed on drop, failures included.
struct DirGuard {
    path: PathBuf,
}

impl DirGuard {
    fn at(name: &str) -> DirGuard {
        let path = std::env::temp_dir().join(format!("lockdown-t23-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        DirGuard { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// The fixture folder of one test: `/var/lib/lockdown-test/fixtures/<tag>/` under the scope,
/// created through sudo and owned by the test user. The drop always removes the fixture dir
/// and the scope folder (the task's cleanup rule); the tests run one after another, so no
/// other test is hurt.
/// The fixture root is shared by every test in this file, and each guard removes it on drop,
/// so the tests run one at a time (R52, P1 finding: parallel runs broke each other).
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct FixtureGuard {
    path: PathBuf,
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl FixtureGuard {
    fn new(tag: &str) -> FixtureGuard {
        let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let status = Command::new("sudo")
            .args(["install", "-d", "-o", &user_name(), FIXTURE_ROOT])
            .status()
            .expect("sudo runs on the test VM");
        assert!(
            status.success(),
            "sudo install -d -o $USER {FIXTURE_ROOT} failed"
        );
        let path = PathBuf::from(FIXTURE_ROOT).join(tag);
        fs::create_dir_all(&path).expect("the fixture dir is creatable");
        FixtureGuard {
            path,
            _serial: serial,
        }
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        // The per-test folder is the user's; then the scope folder too: sudo must do the last
        // unlink because /var/lib/lockdown-test is root owned (plain remove_dir_all here would
        // stop at an empty fixtures/).
        let _ = fs::remove_dir_all(&self.path);
        let _ = Command::new("sudo")
            .args(["rm", "-rf", FIXTURE_ROOT])
            .status();
    }
}

/// The running daemon; killed and reaped on drop, so no failed assert leaves one behind.
struct DaemonGuard(Child);

impl DaemonGuard {
    fn pid(&self) -> u32 {
        self.0.id()
    }

    /// Reap the daemon after a signal the test sent itself.
    fn wait(&mut self) -> Option<std::process::ExitStatus> {
        self.0.wait().ok()
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Every fixture process a test started; killed and reaped on drop, so no failed assert
/// leaves one behind (the task's cleanup rule).
#[derive(Default)]
struct Children(Vec<Child>);

impl Children {
    /// Start one fixture process and return its index for `child`.
    fn spawn(&mut self, path: &Path) -> usize {
        let child = Command::new(path)
            .arg("300")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the fixture app starts");
        self.0.push(child);
        self.0.len() - 1
    }

    /// Start one fixture process with explicit arguments (RTF5: `patched -o vi <link>`).
    fn spawn_args(&mut self, path: &Path, args: &[&str]) -> usize {
        let child = Command::new(path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the fixture process starts");
        self.0.push(child);
        self.0.len() - 1
    }

    /// Start one fixture process with extra environment values (RTF8: BASH_ENV).
    fn spawn_env(&mut self, path: &Path, args: &[&str], env: &[(&str, &str)]) -> usize {
        let mut command = Command::new(path);
        command.args(args);
        for (name, value) in env {
            command.env(name, value);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the fixture process starts");
        self.0.push(child);
        self.0.len() - 1
    }

    fn child(&mut self, index: usize) -> &mut Child {
        &mut self.0[index]
    }
}

impl Drop for Children {
    fn drop(&mut self) {
        for mut child in self.0.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The system clock of the test VM, shifted by whole hours and always restored (R25). The
/// first shift turns NTP off so nothing corrects the clock mid-test; the drop turns it back
/// on, forces a step when chrony is there, and restarts systemd-timesyncd when it is there.
struct ClockGuard {
    hours: i64,
    ntp_off: bool,
}

impl ClockGuard {
    fn new() -> ClockGuard {
        ClockGuard {
            hours: 0,
            ntp_off: false,
        }
    }

    fn run_sudo(&self, args: &[&str]) -> bool {
        Command::new("sudo")
            .args(args)
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    fn has_cmd(name: &str) -> bool {
        Command::new("sh")
            .args(["-c", &format!("command -v {name} >/dev/null 2>&1")])
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    /// Shift the system clock by `hours` hours (negative back) and remember the shift.
    fn shift_hours(&mut self, hours: i64) {
        if !self.ntp_off {
            if ClockGuard::has_cmd("timedatectl") {
                let ok = self.run_sudo(&["timedatectl", "set-ntp", "false"]);
                println!("timedatectl set-ntp false: {ok}");
            } else {
                println!("timedatectl not present; shifting the clock without it");
            }
            self.ntp_off = true;
        }
        let sign = if hours >= 0 { '+' } else { '-' };
        let arg = format!("{sign}{} hours", hours.abs());
        assert!(
            self.run_sudo(&["date", "-s", &arg]),
            "sudo date -s '{arg}' failed on the test VM"
        );
        self.hours += hours;
    }
}

impl Drop for ClockGuard {
    fn drop(&mut self) {
        // Undo a shift the test body did not undo, then always restore the time sync.
        if self.hours != 0 {
            let sign = if self.hours > 0 { '-' } else { '+' };
            let arg = format!("{sign}{} hours", self.hours.abs());
            let _ = Command::new("sudo").args(["date", "-s", &arg]).status();
            self.hours = 0;
        }
        if ClockGuard::has_cmd("timedatectl") {
            let _ = Command::new("sudo")
                .args(["timedatectl", "set-ntp", "true"])
                .status();
        }
        if ClockGuard::has_cmd("chronyc") {
            let _ = Command::new("sudo").args(["chronyc", "makestep"]).status();
        }
        if ClockGuard::has_cmd("systemctl") {
            let _ = Command::new("sudo")
                .args(["systemctl", "restart", "systemd-timesyncd"])
                .status();
        }
    }
}
