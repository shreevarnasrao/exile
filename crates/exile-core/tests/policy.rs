//! Tests for the stricter-union decision (R1, R2, R10, R11, R12, R17, R28, R29, R45)
//! and the fail-closed allowed behaviour of `decide` and `any_enforcing`.

use exile_core::enforce::{plan, Action};
use exile_core::ist;
use exile_core::model::{
    AppEntry, AppList, ArgFile, BlockAction, EndRule, ListKind, Millis, Os, ProcessInfo, Schedule,
    Settings, State,
};
use exile_core::policy::{any_enforcing, decide, decide_all, PolicyInput, Verdict};

const WIN: Os = Os::Windows;
const LIN: Os = Os::Linux;
const BOOT: &str = "boot-1";
const INSTALL_DIR: &str = r"C:\Program Files\Exile";
const CHROME_SHA: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f9012131415161718192021222324252627";
const STEAM_SHA: &str = "9f8e7d6c5b4a3210fedcba9876543210abcdef0123456789abcdef0123456789";

// ------------------------------------------------------------- fixtures

/// 20 Nov 2026 is a Friday. IST instant of a wall time on that day.
fn at(h: u32, m: u32) -> Millis {
    ist::from_ist(2026, 11, 20, h, m)
}

fn proc(path: &str) -> ProcessInfo {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path).to_string();
    ProcessInfo {
        pid: 100,
        ppid: 4,
        path: path.to_string(),
        name,
        original_filename: None,
        product_name: None,
        sha256: None,
        session: 1,
        has_window: true,
        file_user_writable: false,
        microsoft_signed: false,
        cmdline: Vec::new(),
        arg_files: Vec::new(),
        arg_overflow: false,
        signer: None,
    }
}

fn with_pe(mut p: ProcessInfo, original_filename: &str, product_name: &str) -> ProcessInfo {
    p.original_filename = Some(original_filename.to_string());
    p.product_name = Some(product_name.to_string());
    p
}

fn with_sha(mut p: ProcessInfo, digest: &str) -> ProcessInfo {
    p.sha256 = Some(digest.to_string());
    p
}

fn with_cmdline(mut p: ProcessInfo, args: &[&str]) -> ProcessInfo {
    p.cmdline = args.iter().map(|s| s.to_string()).collect();
    p
}

fn session0(mut p: ProcessInfo) -> ProcessInfo {
    p.session = 0;
    p.has_window = false;
    p
}

/// RTF5: files the platform already resolved from the command line.
fn with_arg_files(mut p: ProcessInfo, files: &[(&str, Option<&str>)]) -> ProcessInfo {
    p.arg_files = files
        .iter()
        .map(|(path, sha)| ArgFile {
            path: path.to_string(),
            sha256: sha.map(|s| s.to_string()),
        })
        .collect();
    p
}

fn app(path: &str) -> AppEntry {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path).to_string();
    AppEntry {
        path: path.to_string(),
        name,
        original_filename: None,
        product_name: None,
        sha256: None,
        size: None,
        signer: None,
    }
}

fn allow_list(id: &str, paths: &[&str]) -> AppList {
    AppList {
        id: id.to_string(),
        name: id.to_string(),
        kind: ListKind::Allow,
        apps: paths.iter().map(|p| app(p)).collect(),
    }
}

fn block_list(id: &str, paths: &[&str]) -> AppList {
    AppList {
        id: id.to_string(),
        name: id.to_string(),
        kind: ListKind::Block,
        apps: paths.iter().map(|p| app(p)).collect(),
    }
}

fn sched(id: &str, list_id: &str, start: Millis, end: Millis) -> Schedule {
    Schedule {
        id: id.to_string(),
        list_id: list_id.to_string(),
        start,
        end: EndRule::At { end },
        repeat: None,
        breaks: None,
        test_mode: false,
        cancelled: false,
        allowance_min: None,
        intention: None,
    }
}

fn state() -> State {
    State {
        generation: 0,
        settings: Settings::default(),
        lists: Vec::new(),
        schedules: Vec::new(),
        recent: Vec::new(),
        last_trusted: None,
        allowance_use: Vec::new(),
    }
}

/// A policy input with trusted time unknown (`now: None`) and no known host hashes.
fn input(st: &State) -> PolicyInput<'_> {
    PolicyInput {
        state: st,
        now: None,
        boot_id: BOOT,
        os: WIN,
        install_dir: INSTALL_DIR,
        windows_dir: exile_core::model::DEFAULT_WINDOWS_DIR,
        chrome_hashes: &[],
        host_hashes: &[],
    }
}

// ---------------------------------------------------------------- r01

/// R1: while an allowlist block is active, a checked app may run; every other app is blocked.
/// A session-0 helper and the shell stay exempt (R45).
#[test]
fn r01_allowlist_blocks_other_apps() {
    let mut st = state();
    st.lists.push(allow_list(
        "work",
        &[r"C:\Program Files\Microsoft VS Code\Code.exe"],
    ));
    st.schedules.push(sched("s1", "work", at(9, 0), at(12, 0)));

    let code = with_sha(
        with_pe(
            proc(r"C:\Program Files\Microsoft VS Code\Code.exe"),
            "Code.exe",
            "Visual Studio Code",
        ),
        CHROME_SHA,
    );
    let notepad = proc(r"C:\Windows\System32\notepad.exe");
    let explorer = proc(r"C:\Windows\explorer.exe");
    let smss = session0(proc(r"C:\Windows\System32\smss.exe"));

    let ip = input(&st);
    assert!(any_enforcing(&ip));
    assert_eq!(decide(&ip, &code), Verdict::Allow);
    assert_eq!(decide(&ip, &notepad), Verdict::Block);
    assert_eq!(decide(&ip, &explorer), Verdict::Allow); // exempt (R45)
    assert_eq!(decide(&ip, &smss), Verdict::Allow); // exempt: session 0, no window
}

// ---------------------------------------------------------------- r02

/// R2: while a blocklist block is active, a checked app is blocked; every other app may run.
#[test]
fn r02_blocklist_allows_other_apps() {
    let steam = with_sha(proc(r"C:\Program Files (x86)\Steam\steam.exe"), STEAM_SHA);
    let mut st = state();
    st.lists.push(block_list(
        "games",
        &[r"C:\Program Files (x86)\Steam\steam.exe"],
    ));
    // The stored SHA-256 is part of the entry (R43): a renamed copy with the same hash matches it.
    st.lists[0].apps[0].sha256 = Some(STEAM_SHA.to_string());
    st.schedules.push(sched("s1", "games", at(9, 0), at(12, 0)));

    let notepad = proc(r"C:\Windows\System32\notepad.exe");
    let ip = input(&st);
    assert_eq!(decide(&ip, &steam), Verdict::Block);
    assert_eq!(decide(&ip, &notepad), Verdict::Allow);

    // A copy of steam renamed at another path, same SHA-256: still blocked.
    let renamed = with_sha(
        proc(r"C:\Users\shree\Downloads\steam_renamed.exe"),
        STEAM_SHA,
    );
    assert_eq!(decide(&ip, &renamed), Verdict::Block);
}

// ---------------------------------------------------------------- r02, RT2-03

/// The fake SHA-256 of the dash host binary hashed at start.
const DASH_SHA: &str = "3b4b9c8a1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f7081920a3b4c5d6";

/// A Linux policy input at a trusted time inside the s1 block, with the given host hashes.
fn linux_input<'a>(st: &'a State, host_hashes: &'a [String]) -> PolicyInput<'a> {
    PolicyInput {
        state: st,
        now: Some(at(10, 0)),
        boot_id: BOOT,
        os: LIN,
        install_dir: INSTALL_DIR,
        windows_dir: exile_core::model::DEFAULT_WINDOWS_DIR,
        chrome_hashes: &[],
        host_hashes,
    }
}

/// R2 with RT2-03: the interpreter file was renamed, so its name matches no host list,
/// but its running file's SHA-256 is in `PolicyInput.host_hashes`. It is still a script
/// host and the block rule still reads the script it runs from the command line.
#[test]
fn r02_renamed_host_by_hash_is_blocked() {
    let mut st = state();
    st.lists.push(block_list("games", &["/home/u/game.sh"]));
    st.schedules.push(sched("s1", "games", at(9, 0), at(12, 0)));

    // dash renamed to mydash: only the content gives it away.
    let mydash = with_cmdline(
        with_sha(proc("/home/u/mydash"), DASH_SHA),
        &["/home/u/mydash", "/home/u/game.sh"],
    );
    let host_hashes = vec![DASH_SHA.to_string()];
    assert_eq!(
        decide(&linux_input(&st, &host_hashes), &mydash),
        Verdict::Block
    );

    // The same blocklist also names the script by file name from another folder.
    let mut st_name = state();
    st_name
        .lists
        .push(block_list("games", &["/opt/other/game.sh"]));
    st_name
        .schedules
        .push(sched("s1", "games", at(9, 0), at(12, 0)));
    assert_eq!(
        decide(&linux_input(&st_name, &host_hashes), &mydash),
        Verdict::Block
    );

    // Without its hash in the list the renamed name alone is no host: the script rule
    // stays off and the process runs (this is the finding the fix closes).
    assert_eq!(decide(&linux_input(&st, &[]), &mydash), Verdict::Allow);
}

// ---------------------------------------------------------------- r10, r11

/// R10: Task Manager is blocked when the switch is on and a blocklist block is active,
/// allowed when the switch is off, and allowed when no block is active.
#[test]
fn r10_block_task_manager() {
    let taskmgr = with_pe(
        proc(r"C:\Windows\System32\taskmgr.exe"),
        "taskmgr.exe",
        "Task Manager",
    );
    let settings_app = with_pe(
        proc(r"C:\Windows\System32\SystemSettings.exe"),
        "SystemSettings.exe",
        "Settings",
    );

    let mut st = state();
    st.lists.push(block_list(
        "games",
        &[r"C:\Program Files (x86)\Steam\steam.exe"],
    ));
    st.schedules.push(sched("s1", "games", at(9, 0), at(12, 0)));

    // Switch on (the default while a block is active): blocked.
    let mut ip = input(&st);
    ip.now = Some(at(10, 0));
    assert_eq!(decide(&ip, &taskmgr), Verdict::Block);
    assert_eq!(decide(&ip, &settings_app), Verdict::Block);

    // Switch off: not blocked by that rule.
    st.settings.block_task_manager = false;
    st.settings.block_settings = false;
    let ip = input(&st);
    assert_eq!(decide(&ip, &taskmgr), Verdict::Allow);

    // No block at all: allowed.
    let mut st2 = state();
    st2.schedules.clear();
    let ip2 = input(&st2);
    assert_eq!(decide(&ip2, &taskmgr), Verdict::Allow);
    assert_eq!(decide(&ip2, &settings_app), Verdict::Allow);
    assert!(!any_enforcing(&ip2));
}

/// R11: the settings app is blocked when its switch is on, allowed otherwise.
#[test]
fn r11_block_settings() {
    let settings_app = with_pe(
        proc(r"C:\Windows\System32\SystemSettings.exe"),
        "SystemSettings.exe",
        "Settings",
    );
    let mut st = state();
    st.lists.push(block_list(
        "games",
        &[r"C:\Program Files (x86)\Steam\steam.exe"],
    ));
    st.schedules.push(sched("s1", "games", at(9, 0), at(12, 0)));
    let mut ip = input(&st);
    ip.now = Some(at(10, 0));
    assert_eq!(decide(&ip, &settings_app), Verdict::Block);
    st.settings.block_settings = false;
    let ip = input(&st);
    assert_eq!(decide(&ip, &settings_app), Verdict::Allow);
}

// ---------------------------------------------------------------- r17

/// R17: two overlapping (or back-to-back) blocks enforce the stricter union.
/// An app is allowed only when every active allowlist allows it, and blocked when any
/// active blocklist blocks it.
#[test]
fn r17_overlap_union() {
    // Each app lives in its own folder, so the R30 helper rule (same private folder) never
    // bridges two different list entries: a list matches exactly the apps it names.

    // (a) One allowlist 09:00-12:00 {a,b,c} and one 11:00-18:00 {b,c,d}.
    let mut st = state();
    st.lists.push(allow_list(
        "a",
        &[r"C:\Apps\a\a.exe", r"C:\Apps\b\b.exe", r"C:\Apps\c\c.exe"],
    ));
    st.lists.push(allow_list(
        "d",
        &[r"C:\Apps\b\b.exe", r"C:\Apps\c\c.exe", r"C:\Apps\d\d.exe"],
    ));
    st.schedules.push(sched("s1", "a", at(9, 0), at(12, 0)));
    st.schedules.push(sched("s2", "d", at(11, 0), at(18, 0)));

    for &(h, m, want_a, want_d) in &[
        (10, 0, Verdict::Allow, Verdict::Block),
        (11, 30, Verdict::Block, Verdict::Block),
        (13, 0, Verdict::Block, Verdict::Allow),
    ] {
        let mut ip = input(&st);
        ip.now = Some(at(h, m));
        assert_eq!(
            decide(&ip, &proc(r"C:\Apps\a\a.exe")),
            want_a,
            "a at {:02}:{:02}",
            h,
            m
        );
        assert_eq!(
            decide(&ip, &proc(r"C:\Apps\d\d.exe")),
            want_d,
            "d at {:02}:{:02}",
            h,
            m
        );
    }

    // (b) An allowlist {a,b} plus a blocklist {b} active together: b is blocked, a allowed.
    let mut st2 = state();
    st2.lists
        .push(allow_list("ab", &[r"C:\Apps\a\a.exe", r"C:\Apps\b\b.exe"]));
    st2.lists.push(block_list("b", &[r"C:\Apps\b\b.exe"]));
    st2.schedules.push(sched("s1", "ab", at(9, 0), at(12, 0)));
    st2.schedules.push(sched("s2", "b", at(9, 0), at(12, 0)));
    let mut ip = input(&st2);
    ip.now = Some(at(9, 30));
    assert_eq!(decide(&ip, &proc(r"C:\Apps\b\b.exe")), Verdict::Block);
    assert_eq!(decide(&ip, &proc(r"C:\Apps\a\a.exe")), Verdict::Allow);

    // (c) Back-to-back 09:00-12:00 and 12:00-18:00: at exactly 12:00 the second list rules.
    let mut st3 = state();
    st3.lists.push(allow_list(
        "a",
        &[r"C:\Apps\a\a.exe", r"C:\Apps\b\b.exe", r"C:\Apps\c\c.exe"],
    ));
    st3.lists
        .push(allow_list("d", &[r"C:\Apps\b\b.exe", r"C:\Apps\d\d.exe"]));
    st3.schedules.push(sched("s1", "a", at(9, 0), at(12, 0)));
    st3.schedules.push(sched("s2", "d", at(12, 0), at(18, 0)));
    let mut ip = input(&st3);
    ip.now = Some(at(12, 0));
    assert_eq!(decide(&ip, &proc(r"C:\Apps\a\a.exe")), Verdict::Block);
    assert_eq!(decide(&ip, &proc(r"C:\Apps\d\d.exe")), Verdict::Allow);
}

// ---------------------------------------------------------------- r28, r29

/// R28: Chrome is blocked in every list until its exact install path is allowed in settings.
#[test]
fn r28_chrome_blocked_by_default() {
    let chrome = with_pe(
        with_sha(
            proc(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            CHROME_SHA,
        ),
        "chrome.exe",
        "Google Chrome",
    );

    // Chrome on the app allowlist, but not in chrome_allowed: still blocked (R28).
    let mut st = state();
    st.lists.push(allow_list(
        "browsers",
        &[r"C:\Program Files\Google\Chrome\Application\chrome.exe"],
    ));
    st.schedules
        .push(sched("s1", "browsers", at(9, 0), at(12, 0)));
    let ip = input(&st);
    assert_eq!(decide(&ip, &chrome), Verdict::Block);

    // Its exact path in chrome_allowed and on the allowlist: allowed.
    let mut st2 = state();
    st2.settings.chrome_allowed = vec![app(
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    )];
    st2.lists.push(allow_list(
        "browsers",
        &[r"C:\Program Files\Google\Chrome\Application\chrome.exe"],
    ));
    st2.schedules
        .push(sched("s1", "browsers", at(9, 0), at(12, 0)));
    let ip2 = input(&st2);
    assert_eq!(decide(&ip2, &chrome), Verdict::Allow);

    // No block at all: allowed.
    let mut st3 = state();
    st3.schedules.clear();
    let ip3 = input(&st3);
    assert_eq!(decide(&ip3, &chrome), Verdict::Allow);
}

/// The Health check's test block blocks only its test app: Chrome, Task Manager and Settings
/// stay open (21 Nov 2026: the check closed Chrome). A real block, or a test block of the
/// owner's, still closes them.
#[test]
fn self_check_block_starts_no_global_rule() {
    let chrome = with_pe(
        with_sha(
            proc(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            CHROME_SHA,
        ),
        "chrome.exe",
        "Google Chrome",
    );
    let taskmgr = with_pe(
        proc(r"C:\Windows\System32\taskmgr.exe"),
        "taskmgr.exe",
        "Microsoft® Windows® Operating System",
    );
    let probe = proc(r"C:\Users\u\AppData\Local\Temp\exile-check-1\exile-check.exe");
    let decide_at = |st: &State, p: &ProcessInfo| {
        let mut ip = input(st);
        ip.now = Some(at(10, 0));
        decide(&ip, p)
    };
    let mut st = state();
    st.settings.block_task_manager = true;
    st.lists.push(block_list(
        "check-1",
        &[r"C:\Users\u\AppData\Local\Temp\exile-check-1\exile-check.exe"],
    ));
    let mut check = sched("check-1-test", "check-1", at(9, 0), at(12, 0));
    check.test_mode = true;
    st.schedules.push(check);
    assert_eq!(decide_at(&st, &probe), Verdict::Block);
    assert_eq!(decide_at(&st, &chrome), Verdict::Allow);
    assert_eq!(decide_at(&st, &taskmgr), Verdict::Allow);

    // The same id on a real block counts as a real block.
    let mut real = st.clone();
    real.schedules[0].test_mode = false;
    assert_eq!(decide_at(&real, &chrome), Verdict::Block);
    assert_eq!(decide_at(&real, &taskmgr), Verdict::Block);

    // Another test block next to the check: the global rules hold.
    let mut both = st.clone();
    let mut other = sched("t2", "check-1", at(9, 0), at(12, 0));
    other.test_mode = true;
    both.schedules.push(other);
    assert_eq!(decide_at(&both, &chrome), Verdict::Block);
}

/// R10, R11 (21 Nov 2026): an allow list that does not name Task Manager or Settings does
/// not close them; only their switches do.
#[test]
fn allow_list_leaves_task_manager_and_settings_to_their_switches() {
    let taskmgr = with_pe(
        proc(r"C:\Windows\System32\taskmgr.exe"),
        "taskmgr.exe",
        "Task Manager",
    );
    let settings_app = with_pe(
        proc(r"C:\Windows\ImmersiveControlPanel\SystemSettings.exe"),
        "SystemSettings.exe",
        "Settings",
    );
    let mut st = state();
    // Both switches are on by default; turn them off to see what the allow list alone does.
    st.settings.block_task_manager = false;
    st.settings.block_settings = false;
    st.lists.push(allow_list(
        "work",
        &[r"C:\Users\u\AppData\Local\Programs\t3code\T3 Code (Beta).exe"],
    ));
    st.schedules.push(sched("s1", "work", at(9, 0), at(12, 0)));
    let ip = input(&st);
    assert_eq!(decide(&ip, &taskmgr), Verdict::Allow);
    assert_eq!(decide(&ip, &settings_app), Verdict::Allow);
    let game = proc(r"C:\Games\game.exe");
    assert_eq!(decide(&ip, &game), Verdict::Block);

    st.settings.block_task_manager = true;
    st.settings.block_settings = true;
    let ip = input(&st);
    assert_eq!(decide(&ip, &taskmgr), Verdict::Block);
    assert_eq!(decide(&ip, &settings_app), Verdict::Block);
}

/// Allow lists on Windows (21 Nov 2026): the windowless children of an allowed app (the
/// shells and tools an allowed editor runs) stay open, through a chain; a child with a
/// window, and a child a block list names, still close.
#[test]
fn allowed_app_keeps_its_windowless_children() {
    let ide_path = r"C:\Users\u\AppData\Local\Programs\t3code\T3 Code (Beta).exe";
    let mut st = state();
    st.lists.push(allow_list("work", &[ide_path]));
    st.lists.push(block_list("games", &[r"C:\Games\game.exe"]));
    st.schedules.push(sched("s1", "work", at(9, 0), at(12, 0)));
    st.schedules.push(sched("s2", "games", at(9, 0), at(12, 0)));
    let ip = input(&st);
    let with = |path: &str, pid: u32, ppid: u32, window: bool| {
        let mut p = proc(path);
        p.pid = pid;
        p.ppid = ppid;
        p.has_window = window;
        p
    };
    let procs = vec![
        with(ide_path, 10, 1, true),
        with(r"C:\Windows\System32\cmd.exe", 11, 10, false),
        with(r"C:\Program Files\Git\cmd\git.exe", 12, 11, false),
        with(r"C:\Users\u\AppData\Local\node\node.exe", 13, 12, false),
        // A window from the allowed app's shell: an app of its own.
        with(r"C:\Users\u\Apps\other.exe", 14, 11, true),
        // Named by a block list: closes even as a child.
        with(r"C:\Games\game.exe", 15, 11, false),
        // Not a child of the allowed app.
        with(r"C:\Users\u\Apps\tool.exe", 16, 1, false),
    ];
    assert_eq!(
        decide_all(&ip, &procs),
        vec![
            Verdict::Allow,
            Verdict::Allow,
            Verdict::Allow,
            Verdict::Allow,
            Verdict::Block,
            Verdict::Block,
            Verdict::Block,
        ]
    );

    // Linux has no window data in v1: a child stays enforced there.
    let lin_procs = vec![
        with("/home/u/apps/ide", 10, 1, false),
        with("/usr/bin/bash", 11, 10, false),
    ];
    let mut st_l = state();
    st_l.lists.push(allow_list("work", &["/home/u/apps/ide"]));
    st_l.schedules
        .push(sched("s1", "work", at(9, 0), at(12, 0)));
    let mut ip_l = input(&st_l);
    ip_l.os = Os::Linux;
    assert_eq!(
        decide_all(&ip_l, &lin_procs),
        vec![Verdict::Allow, Verdict::Block]
    );
}

/// R30 under the R45 addendum (22 Nov 2026): a windowless child of an allowed shell is still
/// blocked when it runs from the install folder of an app the block closes. Without this, a
/// game's windowless server started from cmd stayed open while the game itself closed.
#[test]
fn freed_child_in_a_blocked_apps_folder_still_closes() {
    let ide_path = r"C:\Users\u\AppData\Local\Programs\t3code\T3 Code (Beta).exe";
    let mut st = state();
    st.lists.push(allow_list("work", &[ide_path]));
    st.schedules.push(sched("s1", "work", at(9, 0), at(12, 0)));
    let ip = input(&st);
    let mut ide = proc(ide_path);
    ide.pid = 10;
    ide.ppid = 1;
    let mut game = proc(r"C:\Program Files\Steam\steamapps\common\Game\game.exe");
    game.pid = 20;
    game.ppid = 1;
    let procs = vec![
        ide,
        background(r"C:\Windows\System32\cmd.exe", 11, 10),
        game,
        background(
            r"C:\Program Files\Steam\steamapps\common\Game\server.exe",
            21,
            11,
        ),
        background(r"C:\Program Files\Git\usr\bin\bash.exe", 22, 11),
    ];
    assert_eq!(
        decide_all(&ip, &procs),
        vec![
            Verdict::Allow,
            Verdict::Allow,
            Verdict::Block,
            Verdict::Block,
            Verdict::Allow,
        ]
    );
}

/// R29: copies of Chrome are blocked even when Chrome itself is allowed elsewhere.
#[test]
fn r29_chrome_copies_blocked() {
    let chrome_path = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let allowed = with_pe(
        with_sha(proc(chrome_path), CHROME_SHA),
        "chrome.exe",
        "Google Chrome",
    );
    let renamed = with_pe(
        with_sha(proc(r"C:\Users\shree\Chrome\chrome_copy.exe"), CHROME_SHA),
        "chrome_copy.exe",
        "Google Chrome",
    );
    let portable = proc(r"C:\Users\shree\Downloads\ChromePortable\chrome.exe");
    let hash_only = with_sha(proc(r"C:\Windows\Temp\cc.bin"), CHROME_SHA);
    let copy_at_other_path = with_pe(
        with_sha(proc(r"C:\Users\shree\Chrome\other\chrome.exe"), CHROME_SHA),
        "chrome.exe",
        "Google Chrome",
    );

    let mut st = state();
    st.settings.chrome_allowed = vec![app(chrome_path)];
    // The copies run during a blocklist block that does not list Chrome (R29).
    st.lists.push(block_list(
        "games",
        &[r"C:\Program Files (x86)\Steam\steam.exe"],
    ));
    st.schedules.push(sched("sb", "games", at(9, 0), at(12, 0)));
    let hashes = [CHROME_SHA.to_string()];
    let mut ip = input(&st);
    ip.chrome_hashes = &hashes[..];

    // The exact allowed install runs; every copy at another path is blocked.
    assert_eq!(decide(&ip, &allowed), Verdict::Allow);
    assert_eq!(decide(&ip, &renamed), Verdict::Block);
    assert_eq!(decide(&ip, &portable), Verdict::Block);
    // A copy whose only identifying feature is a known hash.
    assert_eq!(decide(&ip, &hash_only), Verdict::Block);
    assert_eq!(decide(&ip, &copy_at_other_path), Verdict::Block);

    // A Chrome process whose ppid is an allowed app is judged by itself, not by its parent
    // (DECISIONS.md: child processes are not allowed because of their parent).
    let mut child = renamed;
    child.ppid = 4;
    assert_eq!(decide(&ip, &child), Verdict::Block);
}

// ---------------------------------------------------------------- r45

/// R45: the shell, session-0 helpers and Exile's own files stay exempt; admin and kill
/// tools are not exempt; with protection off everything is allowed.
#[test]
fn r45_system_exempt() {
    let explorer = proc(r"C:\Windows\explorer.exe");
    let dwm = session0(proc(r"C:\Windows\System32\dwm.exe"));
    let wmic = proc(r"C:\Windows\System32\wbem\wmic.exe");
    let service = proc(r"C:\Program Files\Exile\bin\exile-service.exe");

    let mut st = state();
    st.lists.push(allow_list(
        "sys",
        &[
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\dwm.exe",
            r"C:\Program Files\Exile\bin\exile-service.exe",
        ],
    ));
    st.schedules.push(sched("s1", "sys", at(9, 0), at(12, 0)));

    let ip = input(&st);
    for p in [&explorer, &dwm, &service] {
        assert_eq!(decide(&ip, p), Verdict::Allow, "exempt: {}", p.path);
    }

    // Admin and kill tools are not in the exempt set: a blocklist block blocks them.
    let mut st2 = state();
    st2.lists.push(block_list(
        "kill-tools",
        &[r"C:\Windows\System32\wbem\wmic.exe"],
    ));
    st2.schedules
        .push(sched("s1", "kill-tools", at(9, 0), at(12, 0)));
    let ip = input(&st2);
    assert_eq!(decide(&ip, &wmic), Verdict::Block);

    // With protection off, everything is allowed (rule 1 of decide).
    let mut st3 = state();
    st3.lists
        .push(allow_list("sys", &[r"C:\Windows\explorer.exe"]));
    st3.schedules.push(sched("s1", "sys", at(9, 0), at(12, 0)));
    st3.settings.protection_on = false;
    let ip = input(&st3);
    for p in [&explorer, &dwm, &wmic, &service] {
        assert_eq!(decide(&ip, p), Verdict::Allow, "protection off: {}", p.path);
    }
}

// ---------------------------------------------------------------- r12

/// R12 (core part): one action per blocked process. `Minimize` only when the setting is
/// `Minimize` and the process has a window; otherwise `Kill`. Allowed processes get no
/// action, and the plan is ordered by pid.
#[test]
fn r12_minimize_or_close() {
    let mut st = state();
    st.lists.push(block_list(
        "games",
        &[r"C:\Program Files (x86)\Steam\steam.exe"],
    ));
    st.schedules.push(sched("s1", "games", at(9, 0), at(12, 0)));
    st.settings.action = BlockAction::Minimize;

    let mut windowed = proc(r"C:\Program Files (x86)\Steam\steam.exe");
    windowed.pid = 11;
    let windowed = with_pe(windowed, "steam.exe", "Steam");
    // The same blocked exe without a window: still enforced (R30), and Kill even under
    // the Minimize action (R12).
    let mut windowless = proc(r"C:\Program Files (x86)\Steam\steam.exe");
    windowless.pid = 22;
    windowless.has_window = false;
    let mut bystander = proc(r"C:\Windows\System32\notepad.exe");
    bystander.pid = 33;
    let procs = vec![windowless, windowed, bystander];

    let mut ip = input(&st);
    ip.now = Some(at(10, 0));
    assert_eq!(
        plan(&ip, &procs),
        vec![Action::Minimize(11), Action::Kill(22)],
    );

    // The same block with the action set to Close: every blocked process is killed.
    st.settings.action = BlockAction::Close;
    let ip = input(&st);
    assert_eq!(plan(&ip, &procs), vec![Action::Kill(11), Action::Kill(22)],);
}

// ---------------------------------------------------------------- r26

/// RTF5, R45: Exile's own install dir is decided before the block match, so a process
/// running from it that names a blocked path among its arg files (exilectl opening a
/// blocked file, say) is not killed.
#[test]
fn r45_install_dir_process_with_blocked_arg_file() {
    let mut st = state();
    st.lists.push(block_list("games", &[r"C:\Games\game.txt"]));
    st.schedules.push(sched("s1", "games", at(9, 0), at(12, 0)));

    let ctl = with_cmdline(
        with_arg_files(
            proc(r"C:\Program Files\Exile\bin\exilectl.exe"),
            &[(r"C:\Games\game.txt", Some("aa11"))],
        ),
        &[r"exilectl.exe", r"C:\Games\game.txt"],
    );
    assert_eq!(
        decide(&input(&st), &ctl),
        Verdict::Allow,
        "a file in the install dir stays exempt even when its command line names a blocked path"
    );
}

// ---------------------------------------------------------------- r26

/// R26, R27: with trusted time unknown a timer block still enforces even if its end is long past
/// by any clock; a test-mode block does not fail closed; an until-restart block from another boot
/// has provably ended.
#[test]
fn r26_offline_does_not_end_early() {
    let mut st = state();
    st.lists.push(block_list("g", &[r"C:\Games\game.exe"]));
    st.schedules.push(sched("old", "g", at(1, 0), at(2, 0)));
    let game = proc(r"C:\Games\game.exe");
    assert_eq!(decide(&input(&st), &game), Verdict::Block);
    // With time known and past the end, the same block is over.
    let mut known = input(&st);
    known.now = Some(at(23, 0));
    assert_eq!(decide(&known, &game), Verdict::Allow);

    let mut test_only = state();
    test_only
        .lists
        .push(block_list("g", &[r"C:\Games\game.exe"]));
    let mut t = sched("t", "g", at(1, 0), at(1, 5));
    t.test_mode = true;
    test_only.schedules.push(t);
    assert_eq!(decide(&input(&test_only), &game), Verdict::Allow);

    let mut restart = state();
    restart.lists.push(block_list("g", &[r"C:\Games\game.exe"]));
    let mut r = sched("r", "g", at(1, 0), at(2, 0));
    r.end = EndRule::UntilRestart {
        boot_id: "another-boot".to_string(),
    };
    restart.schedules.push(r);
    assert_eq!(decide(&input(&restart), &game), Verdict::Allow);
    let mut same = restart.clone();
    same.schedules[0].end = EndRule::UntilRestart {
        boot_id: BOOT.to_string(),
    };
    assert_eq!(decide(&input(&same), &game), Verdict::Block);
}

// ------------------------------------------------- R45 addendum, 21 Nov 2026 (fixes 1, 2, 4)

/// A windowless copy of `proc(path)` with its own pid and parent.
fn background(path: &str, pid: u32, ppid: u32) -> ProcessInfo {
    let mut p = proc(path);
    p.pid = pid;
    p.ppid = ppid;
    p.has_window = false;
    p
}

/// An allow-list block of VS Code only, enforcing at 10:00.
fn vscode_allow_state() -> State {
    let mut st = state();
    st.lists.push(allow_list(
        "work",
        &[r"C:\Program Files\Microsoft VS Code\Code.exe"],
    ));
    st.schedules.push(sched("s1", "work", at(9, 0), at(12, 0)));
    st
}

/// Fix 1 (R52): an allow list closed Windows background processes. A windowless process
/// whose image lives in a protected folder is not blocked by an allow list: SECOCL64.exe in
/// System32, DefenderSessionHelper.exe under ProgramData\Microsoft\Windows Defender, and
/// msedgewebview2.exe under Program Files (x86). A Store app's background task in
/// WindowsApps is the same.
#[test]
fn r45_addendum_allowlist_keeps_windowless_system_processes() {
    let st = vscode_allow_state();
    let mut ip = input(&st);
    ip.now = Some(at(10, 0));
    for path in [
        r"C:\Windows\System32\SECOCL64.exe",
        r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\DefenderSessionHelper.exe",
        r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe",
        r"C:\Program Files\WindowsApps\Microsoft.YourPhone_1.24102.99.0_x64__8wekyb3d8bbwe\PhoneExperienceHost.exe",
    ] {
        let p = background(path, 200, 300);
        assert_eq!(
            decide(&ip, &p),
            Verdict::Allow,
            "{path} is a background process"
        );
        assert!(plan(&ip, &[p]).is_empty(), "{path} gets no action");
    }
}

/// Fix 1 counter-cases (R52): what the addendum does NOT exempt. A windowless exe in a
/// user-writable folder (%LOCALAPPDATA%, Downloads, Desktop, Windows\Temp), the same exe from
/// a protected folder once it shows a window, a path that climbs out with `..`, script hosts
/// (except the R1 essential tools) and admin tools, and every block-list match stay blocked.
#[test]
fn r45_addendum_counter_cases_stay_blocked() {
    let st = vscode_allow_state();
    let mut ip = input(&st);
    ip.now = Some(at(10, 0));
    for path in [
        r"C:\Users\bob\AppData\Local\Agent\agent.exe",
        r"C:\Users\bob\Downloads\msedgewebview2.exe",
        r"C:\Users\bob\Desktop\SECOCL64.exe",
        r"C:\Windows\Temp\SECOCL64.exe",
        r"C:\Windows\Tasks\x.exe",
        r"C:\Windows\System32\Tasks\x.exe",
        r"C:\Program Files\..\Users\bob\agent.exe",
        r"D:\Program Files\Agent\agent.exe",
        // cmd.exe and PowerShell are essential tools (R1 addendum, 21 Nov 2026): see
        // `allow_list_keeps_essential_windows_tools`.
        r"C:\Program Files\Python312\python.exe",
        r"C:\Windows\System32\taskkill.exe",
        r"C:\Windows\System32\sc.exe",
        r"C:\Windows\System32\rundll32.exe",
        r"C:\Windows\System32\regedit.exe",
    ] {
        let p = background(path, 200, 300);
        assert_eq!(decide(&ip, &p), Verdict::Block, "{path} stays blocked");
    }
    // A renamed script host is still one by its PE name.
    let renamed_cmd = with_pe(
        background(r"C:\Program Files\Tools\helper.exe", 201, 300),
        "Cmd.Exe",
        "Microsoft Windows Operating System",
    );
    assert_eq!(decide(&ip, &renamed_cmd), Verdict::Block);
    // A window makes it an app the user sees: enforced as before.
    let mut windowed = background(r"C:\Windows\System32\SECOCL64.exe", 202, 300);
    windowed.has_window = true;
    assert_eq!(decide(&ip, &windowed), Verdict::Block);

    // Block lists are unchanged: a listed windowless process in a protected folder is blocked.
    let mut bl = state();
    bl.lists.push(block_list(
        "web",
        &[r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe"],
    ));
    bl.schedules.push(sched("s2", "web", at(9, 0), at(12, 0)));
    let mut bip = input(&bl);
    bip.now = Some(at(10, 0));
    let webview = background(
        r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe",
        203,
        300,
    );
    assert_eq!(decide(&bip, &webview), Verdict::Block);

    // Chrome (R28, R29) and Task Manager (R10) keep their own rules under an allow list.
    let chrome = with_pe(
        background(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            204,
            300,
        ),
        "chrome.exe",
        "Google Chrome",
    );
    assert_eq!(decide(&ip, &chrome), Verdict::Block);
    let taskmgr = background(r"C:\Windows\System32\taskmgr.exe", 205, 300);
    assert_eq!(decide(&ip, &taskmgr), Verdict::Block);

    // Linux has no window data: a windowless system file is enforced as before.
    let mut lst = state();
    lst.lists.push(allow_list("work", &["/usr/bin/code"]));
    lst.schedules.push(sched("s3", "work", at(9, 0), at(12, 0)));
    let lip = linux_input(&lst, &[]);
    let daemon = background("/usr/bin/some-daemon", 206, 300);
    assert_eq!(decide(&lip, &daemon), Verdict::Block);
}

/// Fix 1 with R30: the windowless helpers of a blocked app stay blocked. A helper that shares
/// the blocked app's install folder (steamwebhelper under Steam), a windowless child of a
/// blocked app (its WebView2), and that child's own children are all closed; a background
/// process of nobody blocked keeps running.
#[test]
fn r45_addendum_r30_helpers_of_a_blocked_app_stay_blocked() {
    let st = vscode_allow_state();
    let mut ip = input(&st);
    ip.now = Some(at(10, 0));
    let mut steam = proc(r"C:\Program Files (x86)\Steam\steam.exe");
    steam.pid = 10;
    steam.ppid = 1;
    let helper = background(
        r"C:\Program Files (x86)\Steam\bin\cef\cef.win7x64\steamwebhelper.exe",
        11,
        1,
    );
    let webview = background(
        r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe",
        12,
        10,
    );
    let renderer = background(
        r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe",
        13,
        12,
    );
    let other = background(r"C:\Windows\System32\SECOCL64.exe", 14, 1);
    let procs = vec![renderer, webview, helper, steam, other];
    assert_eq!(
        plan(&ip, &procs),
        vec![
            Action::Kill(10),
            Action::Kill(11),
            Action::Kill(12),
            Action::Kill(13)
        ],
    );
}

/// Fix 2 (R52): pid 0 ("[System Process]"), pid 4 ("System") and a process with an empty path
/// are never blocked; Windows refuses to stop them, so a block only logged a false close.
#[test]
fn r45_addendum_pid_0_4_and_empty_path_are_not_enforced() {
    let st = vscode_allow_state();
    let mut ip = input(&st);
    ip.now = Some(at(10, 0));
    let mut idle = proc("");
    idle.pid = 0;
    idle.name = "[System Process]".to_string();
    let mut system = proc("");
    system.pid = 4;
    system.name = "System".to_string();
    let mut system_with_path = proc(r"C:\Windows\System32\ntoskrnl.exe");
    system_with_path.pid = 4;
    let mut no_path = proc("");
    no_path.pid = 500;
    no_path.name = "game.exe".to_string();
    for p in [&idle, &system, &system_with_path, &no_path] {
        assert_eq!(decide(&ip, p), Verdict::Allow, "pid {} is skipped", p.pid);
    }
    assert!(plan(&ip, &[idle, system, system_with_path, no_path]).is_empty());
    // A failed session lookup is no user session either (fix 3).
    let mut unknown = proc(r"C:\Users\bob\Downloads\game.exe");
    unknown.session = exile_core::model::SESSION_UNKNOWN;
    assert_eq!(decide(&ip, &unknown), Verdict::Allow);
}

/// Fix 4 (R52): the Windows folder is the one the platform read, not a fixed `C:\Windows`.
/// With Windows in `D:\Windows`, its shell is exempt there, while a `C:\Windows\explorer.exe`
/// a user made is an ordinary program; the System32 set and the shared-folder rule follow.
#[test]
fn r45_addendum_windows_folder_comes_from_the_platform() {
    let st = vscode_allow_state();
    let mut ip = input(&st);
    ip.now = Some(at(10, 0));
    ip.windows_dir = r"D:\Windows";
    assert_eq!(
        decide(&ip, &proc(r"D:\Windows\explorer.exe")),
        Verdict::Allow
    );
    assert_eq!(
        decide(&ip, &proc(r"D:\Windows\System32\dwm.exe")),
        Verdict::Allow
    );
    assert_eq!(
        decide(&ip, &proc(r"C:\Windows\explorer.exe")),
        Verdict::Block
    );
    assert_eq!(
        decide(&ip, &background(r"C:\Windows\System32\SECOCL64.exe", 7, 1)),
        Verdict::Block,
        "C:\\Windows is no protected folder when Windows lives on D:"
    );
    assert_eq!(
        decide(&ip, &background(r"D:\Program Files\Vendor\agent.exe", 8, 1)),
        Verdict::Allow,
        "Program Files on the Windows drive is protected"
    );
    // The default input still reads C:\Windows.
    let mut c = input(&st);
    c.now = Some(at(10, 0));
    assert_eq!(
        decide(&c, &proc(r"C:\Windows\explorer.exe")),
        Verdict::Allow
    );
}

/// R1 addendum (21 Nov 2026): under an allow list, Windows' essential tools stay open in their
/// real folders, with their windowless children. A renamed copy elsewhere, and a tool a block
/// list names, still close.
#[test]
fn allow_list_keeps_essential_windows_tools() {
    let mut st = state();
    st.lists.push(allow_list(
        "work",
        &[r"C:\Users\u\AppData\Local\Programs\t3code\T3 Code (Beta).exe"],
    ));
    st.schedules.push(sched("s1", "work", at(9, 0), at(12, 0)));
    let ip = input(&st);
    let open_paths = [
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe",
        r"C:\Program Files\PowerShell\7\pwsh.exe",
        r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.25.3131.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe",
        r"C:\Program Files\WindowsApps\Microsoft.SecHealthUI_1000.29429.1000.0_x64__8wekyb3d8bbwe\SecHealthUI.exe",
        r"C:\Program Files\WindowsApps\Microsoft.ScreenSketch_11.2609.15.0_x64__8wekyb3d8bbwe\SnippingTool\SnippingTool.exe",
        r"C:\Windows\System32\MdSched.exe",
        r"C:\Windows\System32\CredentialUIBroker.exe",
    ];
    for path in open_paths {
        let mut p = proc(path);
        p.has_window = true;
        assert_eq!(decide(&ip, &p), Verdict::Allow, "{path}");
    }
    let closed_paths = [
        // Renamed copies outside Windows' folders.
        r"C:\Users\u\Downloads\cmd.exe",
        r"C:\Users\u\Downloads\CredentialUIBroker.exe",
        r"C:\Games\PowerShell\7\pwsh.exe",
        r"C:\Program Files\PowerShell\7\sub\pwsh.exe",
        r"C:\Windows\Temp\..\System32\cmd.exe",
        // Other Microsoft store apps and Windows programs.
        r"C:\Program Files\WindowsApps\Microsoft.MicrosoftSolitaireCollection_4.20.0_x64__8wekyb3d8bbwe\Solitaire.exe",
        r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.25.3131.0_x64__8wekyb3d8bbwe\game.exe",
        r"C:\Program Files (x86)\Windows Media Player\wmplayer.exe",
        r"C:\Windows\System32\notepad.exe",
    ];
    for path in closed_paths {
        let mut p = proc(path);
        p.has_window = true;
        assert_eq!(decide(&ip, &p), Verdict::Block, "{path}");
    }

    // A windowless program a shell runs stays open; one with a window closes.
    let with = |path: &str, pid: u32, ppid: u32, window: bool| {
        let mut p = proc(path);
        p.pid = pid;
        p.ppid = ppid;
        p.has_window = window;
        p
    };
    let procs = vec![
        with(r"C:\Windows\System32\cmd.exe", 20, 1, true),
        with(
            r"C:\Users\u\AppData\Local\Programs\Python\Python311\python.exe",
            21,
            20,
            false,
        ),
        with(r"C:\Users\u\Apps\other.exe", 22, 20, true),
    ];
    assert_eq!(
        decide_all(&ip, &procs),
        vec![Verdict::Allow, Verdict::Allow, Verdict::Block]
    );

    // A block list that names one still closes it.
    st.lists
        .push(block_list("shells", &[r"C:\Windows\System32\cmd.exe"]));
    st.schedules
        .push(sched("s2", "shells", at(9, 0), at(12, 0)));
    let ip = input(&st);
    let mut cmd = proc(r"C:\Windows\System32\cmd.exe");
    cmd.has_window = true;
    assert_eq!(decide(&ip, &cmd), Verdict::Block);
}

/// R1 addendum (22 Nov 2026, owner's choice): under an allow list, OneDrive's FileCoAuth.exe
/// stays open only when it is in OneDrive's own folder, its version resource names it, the
/// platform found a Microsoft signature, and it has no window. A block list still closes it,
/// and so does R30 when its parent is blocked.
#[test]
fn allow_list_keeps_signed_onedrive_coauth() {
    let mut st = state();
    st.lists.push(allow_list(
        "work",
        &[r"C:\Users\u\AppData\Local\Programs\t3code\T3 Code (Beta).exe"],
    ));
    st.schedules.push(sched("s1", "work", at(9, 0), at(12, 0)));
    let ip = input(&st);
    let coauth = |path: &str, signed: bool, pe: &str, window: bool| {
        let mut p = with_pe(proc(path), pe, "Microsoft OneDrive");
        p.microsoft_signed = signed;
        p.has_window = window;
        p.file_user_writable = true;
        p
    };
    let user = r"C:\Users\u\AppData\Local\Microsoft\OneDrive\26.204.1019.0007\FileCoAuth.exe";
    for path in [
        user,
        r"C:\Program Files\Microsoft OneDrive\26.204.1019.0007\FileCoAuth.exe",
        r"c:/program files (x86)/microsoft onedrive/26.1/filecoauth.exe",
    ] {
        assert_eq!(
            decide(&ip, &coauth(path, true, "FileCoAuth.exe", false)),
            Verdict::Allow,
            "{path}"
        );
    }
    let closed = [
        // Not signed by Microsoft: a renamed program.
        coauth(user, false, "FileCoAuth.exe", false),
        // A renamed Microsoft program: its version resource names another file.
        coauth(user, true, "msedge.exe", false),
        // A window: FileCoAuth.exe has none.
        coauth(user, true, "FileCoAuth.exe", true),
        // Another folder or another depth.
        coauth(
            r"C:\Users\u\Downloads\26.1\FileCoAuth.exe",
            true,
            "FileCoAuth.exe",
            false,
        ),
        coauth(
            r"C:\Users\u\AppData\Local\Microsoft\OneDrive\FileCoAuth.exe",
            true,
            "FileCoAuth.exe",
            false,
        ),
        coauth(
            r"C:\Users\u\AppData\Local\Microsoft\OneDrive\26.1\x\FileCoAuth.exe",
            true,
            "FileCoAuth.exe",
            false,
        ),
        coauth(
            r"C:\Users\u\AppData\Local\Microsoft\OneDrive\..\OneDrive\26.1\FileCoAuth.exe",
            true,
            "FileCoAuth.exe",
            false,
        ),
        // Another file in OneDrive's folder.
        coauth(
            r"C:\Users\u\AppData\Local\Microsoft\OneDrive\26.1\OneDrive.exe",
            true,
            "FileCoAuth.exe",
            false,
        ),
    ];
    for p in &closed {
        assert_eq!(decide(&ip, p), Verdict::Block, "{}", p.path);
    }

    // R30: it goes with a blocked parent.
    let mut parent = proc(r"C:\Users\u\Games\game.exe");
    parent.pid = 30;
    let mut child = coauth(user, true, "FileCoAuth.exe", false);
    child.pid = 31;
    child.ppid = 30;
    assert_eq!(
        decide_all(&ip, &[parent, child]),
        vec![Verdict::Block, Verdict::Block]
    );

    // Live bug (22 Nov 2026): OneDrive's sync service in the same version folder is not
    // listed and closes; FileCoAuth.exe stays open all the same (no R30 folder tie).
    let mut sync = proc(
        r"C:\Users\u\AppData\Local\Microsoft\OneDrive\26.204.1019.0007\OneDrive.Sync.Service.exe",
    );
    sync.pid = 40;
    sync.has_window = false;
    sync.file_user_writable = true;
    let mut helper = coauth(user, true, "FileCoAuth.exe", false);
    helper.pid = 41;
    helper.ppid = 1234;
    assert_eq!(
        decide_all(&ip, &[sync, helper]),
        vec![Verdict::Block, Verdict::Allow]
    );

    // A block list that names it still closes it.
    st.lists.push(block_list("sync", &[user]));
    st.schedules.push(sched("s2", "sync", at(9, 0), at(12, 0)));
    let ip = input(&st);
    assert_eq!(
        decide(&ip, &coauth(user, true, "FileCoAuth.exe", false)),
        Verdict::Block
    );
}
