//! Tests for the stricter-union decision (R1, R2, R10, R11, R12, R17, R28, R29, R45)
//! and the fail-closed allowed behaviour of `decide` and `any_enforcing`.

use lockdown_core::enforce::{plan, Action};
use lockdown_core::ist;
use lockdown_core::model::{
    AppEntry, AppList, ArgFile, BlockAction, EndRule, ListKind, Millis, Os, ProcessInfo, Schedule,
    Settings, State,
};
use lockdown_core::policy::{any_enforcing, decide, PolicyInput, Verdict};

const WIN: Os = Os::Windows;
const LIN: Os = Os::Linux;
const BOOT: &str = "boot-1";
const INSTALL_DIR: &str = r"C:\Program Files\Lockdown";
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
        cmdline: Vec::new(),
        arg_files: Vec::new(),
        arg_overflow: false,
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

/// R45: the shell, session-0 helpers and Lockdown's own files stay exempt; admin and kill
/// tools are not exempt; with protection off everything is allowed.
#[test]
fn r45_system_exempt() {
    let explorer = proc(r"C:\Windows\explorer.exe");
    let dwm = session0(proc(r"C:\Windows\System32\dwm.exe"));
    let wmic = proc(r"C:\Windows\System32\wbem\wmic.exe");
    let service = proc(r"C:\Program Files\Lockdown\bin\lockdown-service.exe");

    let mut st = state();
    st.lists.push(allow_list(
        "sys",
        &[
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\dwm.exe",
            r"C:\Program Files\Lockdown\bin\lockdown-service.exe",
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

/// RTF5, R45: Lockdown's own install dir is decided before the block match, so a process
/// running from it that names a blocked path among its arg files (lockdownctl opening a
/// blocked file, say) is not killed.
#[test]
fn r45_install_dir_process_with_blocked_arg_file() {
    let mut st = state();
    st.lists.push(block_list("games", &[r"C:\Games\game.txt"]));
    st.schedules.push(sched("s1", "games", at(9, 0), at(12, 0)));

    let ctl = with_cmdline(
        with_arg_files(
            proc(r"C:\Program Files\Lockdown\bin\lockdownctl.exe"),
            &[(r"C:\Games\game.txt", Some("aa11"))],
        ),
        &[r"lockdownctl.exe", r"C:\Games\game.txt"],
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
