//! Tests for app matching (R30, R43).

use exile_core::matching::{
    allow_entry_matches, block_entry_matches, is_shared_folder, script_target,
};
use exile_core::model::{AppEntry, ArgFile, Os, ProcessInfo};

const WIN: Os = Os::Windows;
const LIN: Os = Os::Linux;

fn entry(path: &str) -> AppEntry {
    AppEntry {
        path: path.to_string(),
        name: path.rsplit(['/', '\\']).next().unwrap_or(path).to_string(),
        original_filename: None,
        product_name: None,
        sha256: None,
        size: None,
        signer: None,
    }
}

fn pe(mut e: AppEntry, original_filename: &str, product_name: &str) -> AppEntry {
    e.original_filename = Some(original_filename.to_string());
    e.product_name = Some(product_name.to_string());
    e
}

fn sha(mut e: AppEntry, digest: &str) -> AppEntry {
    e.sha256 = Some(digest.to_string());
    e
}

fn proc(path: &str) -> ProcessInfo {
    ProcessInfo {
        pid: 100,
        ppid: 1,
        path: path.to_string(),
        name: path.rsplit(['/', '\\']).next().unwrap_or(path).to_string(),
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

fn with(
    mut p: ProcessInfo,
    original_filename: Option<&str>,
    product_name: Option<&str>,
) -> ProcessInfo {
    p.original_filename = original_filename.map(str::to_string);
    p.product_name = product_name.map(str::to_string);
    p
}

fn with_sha(mut p: ProcessInfo, digest: &str) -> ProcessInfo {
    p.sha256 = Some(digest.to_string());
    p
}

fn writable(mut p: ProcessInfo) -> ProcessInfo {
    p.file_user_writable = true;
    p
}

fn with_cmdline(mut p: ProcessInfo, args: &[&str]) -> ProcessInfo {
    p.cmdline = args.iter().map(|s| s.to_string()).collect();
    p
}

/// RTF9 (RT6W-02): the arg-file scan of this process hit a size bound.
fn overflow(mut p: ProcessInfo) -> ProcessInfo {
    p.arg_overflow = true;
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

#[test]
fn r43_app_matching() {
    // Allow rule (a), Windows: exact path (case- and slash-insensitive) plus PE names.
    let e = pe(
        entry("C:\\Users\\bob\\Tools\\Edit.app\\edit.exe"),
        "EditPro.exe",
        "EditPro",
    );
    let p = with(
        proc("c:/users/BOB/tools/edit.app/EDIT.EXE"),
        Some("editpro.exe"),
        Some("EditPro"),
    );
    assert!(allow_entry_matches(&e, &p, WIN));
    // Non-match: a stored PE name differs.
    assert!(!allow_entry_matches(
        &e,
        &with(p.clone(), Some("editpro.exe"), Some("Other")),
        WIN
    ));
    // Non-match: the process has no ProductName where the entry stores one.
    assert!(!allow_entry_matches(
        &e,
        &with(p.clone(), Some("editpro.exe"), None),
        WIN
    ));
    // Non-match: a different path never allows.
    assert!(!allow_entry_matches(
        &e,
        &with(
            proc("C:\\Users\\bob\\Tools\\Other\\edit.exe"),
            Some("editpro.exe"),
            Some("EditPro")
        ),
        WIN
    ));

    // Allow rule (a), Linux: exact path and the file is not user-writable, or the SHA-256 is equal.
    let e = sha(entry("/opt/apps/edit"), "aa11");
    assert!(allow_entry_matches(&e, &proc("/opt/apps/edit"), LIN));
    assert!(allow_entry_matches(
        &e,
        &with_sha(writable(proc("/opt/apps/edit")), "AA11"),
        LIN
    ));
    // Non-match: writable and no stored SHA.
    assert!(!allow_entry_matches(
        &e,
        &writable(proc("/opt/apps/edit")),
        LIN
    ));
    // Non-match: writable and a different SHA.
    assert!(!allow_entry_matches(
        &e,
        &with_sha(writable(proc("/opt/apps/edit")), "bb22"),
        LIN
    ));
    // Non-match: a different path (outside the entry's folder, so no helper match either).
    assert!(!allow_entry_matches(&e, &proc("/opt/apps2/edit"), LIN));

    // Allow rule (b) helper, Windows: inside the entry's folder, folder not shared.
    let e = entry("C:\\Users\\bob\\Apps\\MyApp\\app.exe");
    assert!(allow_entry_matches(
        &e,
        &proc("C:\\Users\\bob\\Apps\\MyApp\\lib\\helper.exe"),
        WIN
    ));
    // Non-match: a helper under a shared folder (Downloads) does not group.
    let e = entry("C:\\Users\\bob\\Downloads\\app.exe");
    assert!(!allow_entry_matches(
        &e,
        &proc("C:\\Users\\bob\\Downloads\\x\\helper.exe"),
        WIN
    ));
    // Allow rule (b) helper, Linux: /opt/foo is private, so its helper is grouped.
    let e = entry("/opt/foo/foo");
    assert!(allow_entry_matches(&e, &proc("/opt/foo/lib/helper"), LIN));
    // Non-match: /usr/bin is shared, so helpers there do not group.
    let e = entry("/usr/bin/vim");
    assert!(!allow_entry_matches(&e, &proc("/usr/bin/bash"), LIN));

    // Block rule: path equal (case- and slash-insensitive on Windows).
    let e = entry("C:/Apps/MyApp/game.exe");
    assert!(block_entry_matches(
        &e,
        &proc("c:\\apps\\MYAPP\\GAME.EXE"),
        WIN,
        &[]
    ));
    // Non-match: a different path whose file name differs too (a same-named copy is still blocked).
    assert!(!block_entry_matches(
        &e,
        &proc("C:\\Apps\\Other\\game2.exe"),
        WIN,
        &[]
    ));
    // Block rule: path equal on Linux, exact bytes only.
    let e = entry("/usr/bin/game");
    assert!(block_entry_matches(&e, &proc("/usr/bin/game"), LIN, &[]));
    assert!(!block_entry_matches(&e, &proc("/usr/bin/Game"), LIN, &[]));

    // Block rule: SHA-256 equal (both Some). Every process here lives outside the entry's
    // folder, so only the rule under test can fire: the block-side folder rule (RT6W-04)
    // would match a same-folder helper, and it has its own test.
    let e = sha(entry("C:\\Apps\\a.exe"), "aa11");
    assert!(block_entry_matches(
        &e,
        &with_sha(proc("C:\\Elsewhere\\renamed.exe"), "AA11"),
        WIN,
        &[]
    ));
    // Non-match: both hashes stored but different (path and name differ too, so no other rule fires).
    assert!(!block_entry_matches(
        &e,
        &with_sha(proc("C:\\Elsewhere\\copy.exe"), "bb22"),
        WIN,
        &[]
    ));
    // Non-match: the process has no hash.
    assert!(!block_entry_matches(
        &e,
        &proc("C:\\Elsewhere\\renamed.exe"),
        WIN,
        &[]
    ));

    // Block rule: OriginalFilename plus ProductName equal, non-empty on both.
    let e = pe(entry("C:\\Apps\\a.exe"), "Game.exe", "Super Game");
    let p = with(
        proc("C:\\Elsewhere\\moved.exe"),
        Some("GAME.EXE"),
        Some("super game"),
    );
    assert!(block_entry_matches(&e, &p, WIN, &[]));
    let p_lin = with(
        proc("/opt/apps/moved"),
        Some("GAME.EXE"),
        Some("super game"),
    );
    assert!(block_entry_matches(&e, &p_lin, LIN, &[]));
    // Non-match: the pair is not complete (ProductName differs).
    assert!(!block_entry_matches(
        &e,
        &with(
            proc("C:\\Elsewhere\\moved.exe"),
            Some("GAME.EXE"),
            Some("Other")
        ),
        WIN,
        &[]
    ));
    // Non-match: an empty PE name never pairs.
    assert!(!block_entry_matches(
        &pe(entry("C:\\Apps\\a.exe"), "", "Super Game"),
        &with(
            proc("C:\\Elsewhere\\moved.exe"),
            Some("x"),
            Some("super game")
        ),
        WIN,
        &[]
    ));

    // Block rule: file name equal, case-insensitive on Windows, exact on Linux.
    let e = entry("C:\\Apps\\MyApp\\game.exe");
    assert!(block_entry_matches(
        &e,
        &proc("C:\\Windows\\Temp\\Game.exe"),
        WIN,
        &[]
    ));
    let e = entry("/opt/apps/game");
    assert!(block_entry_matches(&e, &proc("/tmp/game"), LIN, &[]));
    // Non-match: on Linux the name compare is exact.
    assert!(!block_entry_matches(&e, &proc("/tmp/Game"), LIN, &[]));

    // is_shared_folder, Windows shares: drive root, C:\Windows and under it, the fixed roots,
    // C:\Users\<u> and the named user folders; trailing separators do not matter.
    for d in [
        "C:\\",
        "D:/",
        "c:\\Windows",
        "C:\\Windows\\",
        "C:\\Windows\\System32\\spool",
        "C:\\Program Files",
        "C:\\Program Files (x86)/",
        "C:\\ProgramData",
        "C:\\Users\\bob",
        "C:\\Users\\bob\\Downloads",
        "C:\\Users\\bob/AppData\\Local",
        "C:\\Users\\bob\\AppData\\Roaming",
        "C:\\Users\\bob\\AppData\\Local\\Programs",
        "C:\\Users\\bob\\AppData\\Local\\Temp\\",
        "C:\\Users\\bob\\Documents",
        "C:\\Users\\bob\\Desktop",
    ] {
        assert!(is_shared_folder(d, WIN), "windows should share {d}");
    }
    // Windows non-shares: C:\Users itself, subfolders of Program Files, private folders,
    // unnamed user folders, and folders under the named user folders.
    for d in [
        "C:\\Users",
        "C:\\UsersShared",
        "C:\\Program Files\\MyApp",
        "C:\\Dev",
        "C:\\Users\\bob\\projects",
        "C:\\Users\\bob\\AppData\\Local\\MyApp",
        "C:\\Users\\bob\\Downloads\\tool",
        "C:\\Users\\bob\\Documents\\work",
        "C:\\windowsFoo",
    ] {
        assert!(!is_shared_folder(d, WIN), "windows should not share {d}");
    }
    // is_shared_folder, Linux shares and non-shares.
    for d in [
        "/",
        "/tmp/",
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        "/usr/lib",
        "/usr/libexec",
        "/usr/games",
        "/opt",
        "/snap/bin",
        "/home/alice",
        "/home/alice/Downloads",
        "/home/alice/Desktop",
        "/home/alice/Documents",
        "/home/alice/.local/bin",
    ] {
        assert!(is_shared_folder(d, LIN), "linux should share {d}");
    }
    for d in [
        "/etc",
        "/usr",
        "/usr/local",
        "/home",
        "/home/alice/Music",
        "/home/alice/.cache",
        "/home/alice/work",
        "/optFoo",
        "/opt/foo",
        "/snap",
    ] {
        assert!(!is_shared_folder(d, LIN), "linux should not share {d}");
    }
}

/// RT1-11, RT1-04: a user-writable allowed file needs the stored SHA-256 on both systems.
#[test]
fn r43_user_writable_allow_needs_sha() {
    // Linux: the running file is user-writable, so the hashes must be present and equal.
    let e = sha(entry("/home/u/apps/mytool"), "aa11");
    assert!(allow_entry_matches(
        &e,
        &with_sha(writable(proc("/home/u/apps/mytool")), "AA11"),
        LIN
    ));
    // Fail closed: the process has no hash.
    assert!(!allow_entry_matches(
        &e,
        &writable(proc("/home/u/apps/mytool")),
        LIN
    ));
    // Fail closed: the entry has no hash while the process has one.
    assert!(!allow_entry_matches(
        &entry("/home/u/apps/mytool"),
        &with_sha(writable(proc("/home/u/apps/mytool")), "aa11"),
        LIN
    ));
    // Fail closed: both hashes stored, but the file was swapped in place.
    assert!(!allow_entry_matches(
        &e,
        &with_sha(writable(proc("/home/u/apps/mytool")), "bb22"),
        LIN
    ));

    // Windows: the same SHA rule on top of the PE name pair (RT1-11).
    let e = pe(
        sha(entry("C:\\Users\\bob\\Tools\\edit.exe"), "aa11"),
        "EditPro.exe",
        "EditPro",
    );
    let p = writable(with(
        proc("c:/users/bob/tools/edit.exe"),
        Some("EditPro.exe"),
        Some("EditPro"),
    ));
    assert!(allow_entry_matches(&e, &with_sha(p.clone(), "aa11"), WIN));
    // Fail closed: the process has no hash.
    assert!(!allow_entry_matches(&e, &p, WIN));
    // Fail closed: the hashes differ.
    assert!(!allow_entry_matches(&e, &with_sha(p.clone(), "bb22"), WIN));
    // A PE name mismatch still fails even with an equal hash.
    assert!(!allow_entry_matches(
        &e,
        &with_sha(
            with(
                proc("c:/users/bob/tools/edit.exe"),
                Some("EditPro.exe"),
                Some("Other")
            ),
            "aa11"
        ),
        WIN
    ));
}

/// R43 addendum (27 Nov 2026): an allowed app in a user-writable folder (VS Code in
/// AppData) that updated itself has a new SHA-256. It still matches when the new file has a
/// trusted signature, the PE names are equal, and, if the entry recorded one, the publisher
/// is the same. An unsigned app, another publisher, another product, or Linux do not.
#[test]
fn r43_signed_app_update_keeps_the_allow_entry() {
    const MS: &str =
        "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";
    let path = "C:\\Users\\shree\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe";
    let old = pe(
        sha(entry(path), "1172"),
        "electron.exe",
        "Visual Studio Code",
    );
    let updated = |signer: Option<&str>, product: &str| {
        let mut p = writable(with_sha(
            with(proc(path), Some("electron.exe"), Some(product)),
            "163a",
        ));
        p.signer = signer.map(str::to_string);
        p
    };

    // An entry saved before this rule has no publisher: a trusted signature and equal PE
    // names are enough.
    assert!(allow_entry_matches(
        &old,
        &updated(Some(MS), "Visual Studio Code"),
        WIN
    ));
    // Unsigned new file: only the exact file matches (RT1-11).
    assert!(!allow_entry_matches(
        &old,
        &updated(None, "Visual Studio Code"),
        WIN
    ));
    assert!(!allow_entry_matches(
        &old,
        &updated(Some(""), "Visual Studio Code"),
        WIN
    ));
    // Signed, but another product in its place.
    assert!(!allow_entry_matches(
        &old,
        &updated(Some(MS), "Some Game"),
        WIN
    ));

    // An entry that recorded its publisher needs the same publisher.
    let mut recorded = old.clone();
    recorded.signer = Some(MS.to_string());
    assert!(allow_entry_matches(
        &recorded,
        &updated(Some(MS), "Visual Studio Code"),
        WIN
    ));
    assert!(!allow_entry_matches(
        &recorded,
        &updated(
            Some("CN=Someone Else, O=Someone Else, C=US"),
            "Visual Studio Code"
        ),
        WIN
    ));

    // An entry without a product name never takes a new file by signature.
    let mut nameless = old.clone();
    nameless.product_name = None;
    assert!(!allow_entry_matches(
        &nameless,
        &updated(Some(MS), "Visual Studio Code"),
        WIN
    ));

    // Linux keeps the exact-file rule.
    let lin = sha(entry("/home/u/apps/code"), "1172");
    let mut lp = with_sha(writable(proc("/home/u/apps/code")), "163a");
    lp.signer = Some(MS.to_string());
    assert!(!allow_entry_matches(&lin, &lp, LIN));
}

/// RT1-11: when the file is not user-writable, today's rule stands (PE names on Windows,
/// the path alone on Linux; no hash needed).
#[test]
fn r43_protected_allow_keeps_path_rule() {
    // Linux: the path rules, no hash required.
    let e = entry("/usr/games/gl");
    assert!(allow_entry_matches(&e, &proc("/usr/games/gl"), LIN));
    // The path must still be exact.
    assert!(!allow_entry_matches(&e, &proc("/usr/games/gl2"), LIN));
    // Writable and hashless, a lookalike path never allows.
    assert!(!allow_entry_matches(
        &e,
        &writable(proc("/usr/games/gl")),
        LIN
    ));

    // Windows: path plus PE names, no hash needed.
    let e = pe(
        entry("C:\\Program Files\\MyApp\\app.exe"),
        "App.exe",
        "MyApp",
    );
    let p = with(
        proc("c:/program files/myapp/APP.EXE"),
        Some("app.exe"),
        Some("myapp"),
    );
    assert!(allow_entry_matches(&e, &p, WIN));
    assert!(!allow_entry_matches(
        &e,
        &with(p.clone(), Some("Other.exe"), Some("MyApp")),
        WIN
    ));
}

/// RT1-01: in a folder the user can write, only the exact entry itself is allowed.
#[test]
fn r30_helper_in_user_writable_folder_not_allowed() {
    // Linux: a stranger the user dropped into the entry's private folder, different name
    // and sha, is a user-writable file and never groups to the entry.
    let e = sha(entry("/home/u/apps/rt1x/main"), "aa11");
    let stranger = with_sha(writable(proc("/home/u/apps/rt1x/stranger")), "bb22");
    assert!(!allow_entry_matches(&e, &stranger, LIN));
    // A helper with no hash at all is not grouped either.
    assert!(!allow_entry_matches(
        &e,
        &writable(proc("/home/u/apps/rt1x/stranger")),
        LIN
    ));
    // The exact entry itself may still be allowed (R43 rule (a)) when its sha is equal.
    assert!(allow_entry_matches(
        &e,
        &with_sha(writable(proc("/home/u/apps/rt1x/main")), "aa11"),
        LIN
    ));

    // Windows: a helper in the entry's folder, user-writable, is not the app.
    let e = pe(
        entry("C:\\Users\\bob\\Tools\\MyApp\\app.exe"),
        "App.exe",
        "MyApp",
    );
    let helper = writable(with(
        proc("C:\\Users\\bob\\Tools\\MyApp\\lib\\helper.exe"),
        Some("helper.exe"),
        Some("MyApp Helper"),
    ));
    assert!(!allow_entry_matches(&e, &helper, WIN));
}

/// R30: a helper whose own file is not user-writable still groups in a private folder.
#[test]
fn r30_helper_in_protected_folder_allowed() {
    // Linux: /opt/foo is not shared, so its helper is the same app.
    let e = entry("/opt/foo/foo");
    assert!(allow_entry_matches(&e, &proc("/opt/foo/lib/helper"), LIN));
    // Windows: the same grouping under the entry's folder.
    let e = pe(
        entry("C:\\Users\\bob\\Apps\\MyApp\\app.exe"),
        "App.exe",
        "MyApp",
    );
    assert!(allow_entry_matches(
        &e,
        &proc("C:\\Users\\bob\\Apps\\MyApp\\lib\\helper.exe"),
        WIN
    ));
    // The shared-folder rule stands: helpers there never group.
    let e = entry("/usr/bin/vim");
    assert!(!allow_entry_matches(&e, &proc("/usr/bin/bash"), LIN));
}

/// RT1-02: a blocklist entry catches the script a host runs from its command line.
#[test]
fn r02_blocked_script_via_host_is_blocked() {
    // Linux: the blocked script itself runs as dash; the process's own file is the host.
    let dash = with_cmdline(proc("/usr/bin/dash"), &["/usr/bin/dash", "/home/u/game.sh"]);
    assert_eq!(
        script_target(&dash, LIN, &[]).as_deref(),
        Some("/home/u/game.sh")
    );
    // Blocked by path.
    let e = sha(entry("/home/u/game.sh"), "aa11");
    assert!(block_entry_matches(&e, &dash, LIN, &[]));
    // Blocked by file name from another folder's entry.
    let e = entry("/opt/other/game.sh");
    assert!(block_entry_matches(&e, &dash, LIN, &[]));
    // A non-host process reading the same file is not blocked.
    let vim = with_cmdline(proc("/usr/bin/vim"), &["/usr/bin/vim", "/home/u/game.sh"]);
    assert_eq!(script_target(&vim, LIN, &[]), None);
    assert!(!block_entry_matches(&e, &vim, LIN, &[]));
    // Options are skipped; the first non-option argument is the script.
    let dash_opts = with_cmdline(
        proc("/usr/bin/dash"),
        &["/usr/bin/dash", "-e", "-u", "/home/u/game.sh"],
    );
    assert!(block_entry_matches(&e, &dash_opts, LIN, &[]));

    // Windows: cmd.exe /c of a blocked .bat.
    let cmd = with_cmdline(
        with(
            proc("C:\\Windows\\System32\\cmd.exe"),
            Some("Cmd.Exe"),
            Some("Windows Command Processor"),
        ),
        &["cmd.exe", "/c", "C:\\Users\\u\\game.bat"],
    );
    assert_eq!(
        script_target(&cmd, WIN, &[]).as_deref(),
        Some("C:\\Users\\u\\game.bat")
    );
    let e = entry("C:\\Users\\u\\game.bat");
    assert!(block_entry_matches(&e, &cmd, WIN, &[]));
    // The host file name case does not matter on Windows.
    let cmd_ci = with_cmdline(
        proc("C:\\Windows\\System32\\CMD.EXE"),
        &["CMD.EXE", "/c", "C:\\Users\\u\\game.bat"],
    );
    assert!(block_entry_matches(&e, &cmd_ci, WIN, &[]));

    // Windows: PowerShell with -NoProfile and -File.
    let psh = with_cmdline(
        proc("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        &["powershell.exe", "-NoProfile", "-File", "C:\\x\\g.ps1"],
    );
    assert_eq!(
        script_target(&psh, WIN, &[]).as_deref(),
        Some("C:\\x\\g.ps1")
    );
    // Blocked by path and by file name.
    assert!(block_entry_matches(&entry("C:\\x\\g.ps1"), &psh, WIN, &[]));
    assert!(block_entry_matches(
        &entry("D:\\stuff\\g.ps1"),
        &psh,
        WIN,
        &[]
    ));
    // A host that runs nothing (options only) is never blocked by this rule.
    let idle = with_cmdline(
        proc("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        &["powershell.exe", "-NoProfile"],
    );
    assert_eq!(script_target(&idle, WIN, &[]), None);
    assert!(!block_entry_matches(
        &entry("C:\\x\\g.ps1"),
        &idle,
        WIN,
        &[]
    ));
}

/// RT2-01: the ELF loader is a script host, so a blocked app run through the loader is
/// blocked through the program file the loader would run.
#[test]
fn r02_loader_runs_blocked_app_is_blocked() {
    let e = entry("/home/u/game");
    // Direct: the loader's first non-option argument is the program.
    let loader = with_cmdline(
        proc("/lib64/ld-linux-x86-64.so.2"),
        &["/lib64/ld-linux-x86-64.so.2", "/home/u/game"],
    );
    assert!(block_entry_matches(&e, &loader, LIN, &[]));

    // The musl loader is a host too.
    let musl = with_cmdline(
        proc("/lib/ld-musl-x86_64.so.1"),
        &["/lib/ld-musl-x86_64.so.1", "/home/u/game"],
    );
    assert!(block_entry_matches(&e, &musl, LIN, &[]));

    // The --argv0 option takes a value; the program comes after it.
    let loader0 = with_cmdline(
        proc("/lib64/ld-linux-x86-64.so.2"),
        &[
            "/lib64/ld-linux-x86-64.so.2",
            "--argv0",
            "x",
            "/home/u/game",
        ],
    );
    assert_eq!(
        script_target(&loader0, LIN, &[]).as_deref(),
        Some("/home/u/game")
    );
    assert!(block_entry_matches(&e, &loader0, LIN, &[]));

    // The other value-taking options are skipped together with their value.
    let loader_lp = with_cmdline(
        proc("/lib64/ld-linux-x86-64.so.2"),
        &[
            "/lib64/ld-linux-x86-64.so.2",
            "--library-path",
            "/tmp/lib",
            "--list",
            "/home/u/game",
        ],
    );
    assert_eq!(
        script_target(&loader_lp, LIN, &[]).as_deref(),
        Some("/home/u/game")
    );

    // The short name is a loader host too, and the file-name rule reaches the same
    // program from another folder's entry.
    let short = with_cmdline(proc("/lib/ld.so"), &["/lib/ld.so", "/home/u/game"]);
    assert!(block_entry_matches(&e, &short, LIN, &[]));
    assert!(block_entry_matches(
        &entry("/opt/other/game"),
        &short,
        LIN,
        &[]
    ));
}

/// RT2-03: a renamed cmd.exe is still a script host through its PE `OriginalFilename`
/// ("Cmd.Exe"), so the script it runs with /c is blocked.
#[test]
fn r02_renamed_cmd_by_pe_name_is_blocked() {
    let e = entry(r"C:\u\g.bat");
    let x = with_cmdline(
        with(proc(r"C:\Users\u\x.exe"), Some("Cmd.Exe"), None),
        &[r"x.exe", "/c", r"C:\u\g.bat"],
    );
    assert_eq!(script_target(&x, WIN, &[]).as_deref(), Some(r"C:\u\g.bat"));
    assert!(block_entry_matches(&e, &x, WIN, &[]));
    // The file-name rule reaches the same script from another folder's entry too.
    assert!(block_entry_matches(&entry(r"D:\other\g.bat"), &x, WIN, &[]));

    // The PE name is Windows-only: the same pair on Linux is no host.
    assert_eq!(
        script_target(
            &with_cmdline(
                with(proc("/home/u/x"), Some("Cmd.Exe"), None),
                &["x", "/c", "/home/u/g.bat"]
            ),
            LIN,
            &[],
        ),
        None
    );

    // Without the PE name the rename is unknown: no script rule, and the other rules
    // see neither the path nor a name or PE pair.
    let no_pe = with_cmdline(proc(r"C:\Users\u\x.exe"), &[r"x.exe", "/c", r"C:\u\g.bat"]);
    assert_eq!(script_target(&no_pe, WIN, &[]), None);
    assert!(!block_entry_matches(&e, &no_pe, WIN, &[]));
}

/// R1: the loader's command line names the program it runs, but a command line never
/// allows anything (RT2-01): an allowlist entry for that program does not allow the loader.
#[test]
fn r01_loader_cmdline_never_allows() {
    let loader = with_cmdline(
        proc("/lib64/ld-linux-x86-64.so.2"),
        &["/lib64/ld-linux-x86-64.so.2", "/opt/work/allowed"],
    );
    // Reading the target is block side only; the allow side never reads the command line.
    assert_eq!(
        script_target(&loader, LIN, &[]).as_deref(),
        Some("/opt/work/allowed")
    );
    let e = entry("/opt/work/allowed");
    assert!(!allow_entry_matches(&e, &loader, LIN));
}

/// R1: a command line is user input and set by the user, so it may add blocking
/// (r02_blocked_script_via_host_is_blocked) and never allows anything.
#[test]
fn r01_script_cmdline_never_allows() {
    // Linux: the allowlisted script file, run through dash, does not allow dash.
    let e = sha(entry("/home/u/allowed.sh"), "aa11");
    let dash = with_cmdline(
        proc("/usr/bin/dash"),
        &["/usr/bin/dash", "/home/u/allowed.sh"],
    );
    assert_eq!(
        script_target(&dash, LIN, &[]).as_deref(),
        Some("/home/u/allowed.sh")
    );
    assert!(!allow_entry_matches(&e, &dash, LIN));

    // Windows: cmd /c of an allowlisted .bat does not allow cmd.exe.
    let e = entry("C:\\Users\\u\\ok.bat");
    let cmd = with_cmdline(
        proc("C:\\Windows\\System32\\cmd.exe"),
        &["cmd.exe", "/c", "C:\\Users\\u\\ok.bat"],
    );
    assert!(!allow_entry_matches(&e, &cmd, WIN));

    // An entry for the host program itself still rules on the host's own file:
    // the command line neither grants nor takes away (script_target is block side only).
    let e = sha(entry("/usr/bin/dash"), "aa11");
    let dash_games = with_cmdline(proc("/usr/bin/dash"), &["/usr/bin/dash", "/home/u/game.sh"]);
    assert!(allow_entry_matches(&e, &dash_games, LIN));
}

/// RTF5, RT3-01 to RT3-04: a blocked file named anywhere on the command line blocks the
/// process, for every process: no host kind needed, no first-argument guessing left.
#[test]
fn r02_arg_files_block_wherever_the_file_is_named() {
    // The blocklist entry holds path, name and sha256 (R43).
    let e = sha(entry("/home/u/game.sh"), "aa11");

    // By path: an interpreter the host lists never knew (RT3-04, the myawk case).
    let myawk = with_arg_files(
        with_cmdline(proc("/usr/bin/myawk"), &["myawk", "-f", "/home/u/game.sh"]),
        &[("/home/u/game.sh", Some("aa11"))],
    );
    assert!(block_entry_matches(&e, &myawk, LIN, &[]));

    // By path: the value of an attached option is a real file on the line (RT3-03).
    let optval = with_arg_files(
        with_cmdline(proc("/usr/bin/myawk"), &["myawk", "--f=/home/u/game.sh"]),
        &[("/home/u/game.sh", Some("aa11"))],
    );
    assert!(block_entry_matches(&e, &optval, LIN, &[]));

    // By hash: a renamed or hard-linked script, same bytes under another path (RT3-02).
    let renamed = with_arg_files(
        with_cmdline(proc("/usr/bin/host"), &["host", "/tmp/renamed.sh"]),
        &[("/tmp/renamed.sh", Some("aa11"))],
    );
    assert!(block_entry_matches(&e, &renamed, LIN, &[]));

    // By name only: the entry's file name equals the arg file's file name.
    let e_other = entry("/opt/other/game.sh");
    let by_name = with_arg_files(proc("/usr/bin/myawk"), &[("/tmp/x/extra/game.sh", None)]);
    assert!(block_entry_matches(&e_other, &by_name, LIN, &[]));

    // The arg file is not the process itself: a hash check against the PROCESS's own
    // file would find nothing here, the arg file's sha does (RT3-02's hard link).
    assert_ne!(renamed.path, "/tmp/renamed.sh");

    // No match, no block: a decoy file with a different name, path and hash.
    let decoy = with_arg_files(proc("/usr/bin/vim"), &[("/tmp/notes.txt", Some("bb22"))]);
    assert!(!block_entry_matches(&e, &decoy, LIN, &[]));

    // Windows: the same three ways, with the Windows path and case rules.
    let e_win = sha(entry("C:\\Apps\\game.bat"), "aa11");
    let host = with_arg_files(
        with_cmdline(
            proc("C:\\Users\\u\\strange.exe"),
            &[r"strange.exe", "-File", r"C:\Users\u\game.bat"],
        ),
        &[(r"c:\users\u\GAME.BAT", Some("AA11"))],
    );
    assert!(block_entry_matches(&e_win, &host, WIN, &[]));
    let renamed_win = with_arg_files(
        proc("C:\\Users\\u\\host.exe"),
        &[(r"C:\Users\u\deleted\game2.bat", Some("aa11"))],
    );
    assert!(block_entry_matches(&e_win, &renamed_win, WIN, &[]));
    let decoy_win = with_arg_files(
        proc("C:\\Windows\\notepad.exe"),
        &[(r"C:\x\notes.txt", None)],
    );
    assert!(!block_entry_matches(&e_win, &decoy_win, WIN, &[]));
}

/// RTF5, R1: the command line only ever adds blocking. An allowlist entry for a file
/// that appears only in another process's arg files allows nothing there (and the
/// helper grouping, which reads only exe paths, never fires from an arg file).
#[test]
fn r01_arg_files_never_allow() {
    // Linux: the allowlisted script, named in dash's arg files, does not allow dash.
    let e = sha(entry("/opt/work/allowed"), "aa11");
    let loader = with_cmdline(
        with_arg_files(
            proc("/lib64/ld-linux-x86-64.so.2"),
            &[("/opt/work/allowed", Some("aa11"))],
        ),
        &["/lib64/ld-linux-x86-64.so.2", "/opt/work/allowed"],
    );
    assert!(!allow_entry_matches(&e, &loader, LIN));
    // An unrelated interpreter naming the allowed path: not allowed by it either.
    let stranger = with_arg_files(
        proc("/usr/bin/myawk"),
        &[("/opt/work/allowed", Some("aa11"))],
    );
    assert!(!allow_entry_matches(&e, &stranger, LIN));

    // Windows: an entry naming another app's file stays about the exe, not the command
    // line: the stranger runs elsewhere, so the helper grouping cannot reach it either.
    let e_win = pe(
        entry("C:\\Users\\bob\\Apps\\MyApp\\app.exe"),
        "App.exe",
        "MyApp",
    );
    let p_win = with_arg_files(
        proc("C:\\Users\\bob\\OtherPlace\\stranger.exe"),
        &[(r"C:\Users\bob\Apps\MyApp\app.exe", Some("aa11"))],
    );
    assert!(!allow_entry_matches(&e_win, &p_win, WIN));
}

#[test]
fn r30_multiprocess_and_no_window() {
    // A helper of VS Code, deep in the install folder, is the same app (R30).
    let e = pe(
        entry("C:\\Users\\bob\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"),
        "Code.exe",
        "Visual Studio Code",
    );
    let rg = proc("C:\\Users\\bob\\AppData\\Local\\Programs\\Microsoft VS Code\\resources\\app\\node_modules\\rg.exe");
    assert!(allow_entry_matches(&e, &rg, WIN));
    // An app with no window is still matched the same way.
    let mut no_window = rg.clone();
    no_window.has_window = false;
    assert_eq!(
        allow_entry_matches(&e, &rg, WIN),
        allow_entry_matches(&e, &no_window, WIN)
    );

    // notepad.exe does not group to cmd.exe: System32 sits under shared C:\Windows.
    let e = pe(
        entry("C:\\Windows\\System32\\notepad.exe"),
        "Notepad.exe",
        "Notepad",
    );
    let cmd = with(
        proc("C:\\Windows\\System32\\cmd.exe"),
        Some("Cmd.Exe"),
        Some("Windows Command Processor"),
    );
    assert!(!allow_entry_matches(&e, &cmd, WIN));
    let mut cmd_no_window = cmd.clone();
    cmd_no_window.has_window = false;
    assert_eq!(
        allow_entry_matches(&e, &cmd, WIN),
        allow_entry_matches(&e, &cmd_no_window, WIN)
    );

    // On Linux, /opt/foo groups its own helper.
    let e = entry("/opt/foo/foo");
    let helper = proc("/opt/foo/lib/helper");
    assert!(allow_entry_matches(&e, &helper, LIN));
    let mut helper_no_window = helper.clone();
    helper_no_window.has_window = false;
    assert_eq!(
        allow_entry_matches(&e, &helper, LIN),
        allow_entry_matches(&e, &helper_no_window, LIN)
    );

    // /usr/bin is shared: vim does not allow bash.
    let e = entry("/usr/bin/vim");
    let bash = proc("/usr/bin/bash");
    assert!(!allow_entry_matches(&e, &bash, LIN));
    let mut bash_no_window = bash.clone();
    bash_no_window.has_window = false;
    assert_eq!(
        allow_entry_matches(&e, &bash, LIN),
        allow_entry_matches(&e, &bash_no_window, LIN)
    );
}

/// RT6W-04: a blocklist entry groups the helpers in its private folder, like the allow
/// side groups them (R30) — but in the safe direction: any process under the entry's
/// folder is blocked, including one whose file the user can write.
#[test]
fn rt6w_04_block_side_groups_folder() {
    // A helper in the entry's folder or under it is blocked with the app.
    let e = entry("C:\\Games\\X\\game.exe");
    assert!(block_entry_matches(
        &e,
        &proc("C:\\Games\\X\\bin\\shipping.exe"),
        WIN,
        &[]
    ));
    assert!(block_entry_matches(
        &e,
        &proc("C:\\Games\\X\\helper.exe"),
        WIN,
        &[]
    ));
    // Unlike the allow side, the block side does not skip user-writable helpers.
    assert!(block_entry_matches(
        &e,
        &writable(proc("C:\\Games\\X\\helper.exe")),
        WIN,
        &[]
    ));
    // An app in another tree is untouched.
    assert!(!block_entry_matches(
        &e,
        &proc("C:\\Windows\\notepad.exe"),
        WIN,
        &[]
    ));
    // The entry's own path still matches (rule a) with or without the new rule.
    assert!(block_entry_matches(
        &e,
        &proc("C:\\Games\\X\\game.exe"),
        WIN,
        &[]
    ));

    // A shared folder does not group, so Downloads stays per-exact-exe.
    let dl = entry("C:\\Users\\me\\Downloads\\game.exe");
    assert!(!block_entry_matches(
        &dl,
        &proc("C:\\Users\\me\\Downloads\\other.exe"),
        WIN,
        &[]
    ));

    // Linux: /opt/game groups a helper under it (/, /opt itself stay shared).
    let lin = entry("/opt/game/game");
    assert!(block_entry_matches(
        &lin,
        &proc("/opt/game/bin/helper"),
        LIN,
        &[]
    ));
    assert!(!block_entry_matches(
        &lin,
        &proc("/opt/other/puzzle"),
        LIN,
        &[]
    ));
    // /usr/bin is shared: foo does not block bar.
    let usr = entry("/usr/bin/foo");
    assert!(!block_entry_matches(&usr, &proc("/usr/bin/bar"), LIN, &[]));
}

/// RTF9 (RT6W-02): when the arg-file scan hit a size bound, a block entry that
/// matches nothing about the process still blocks it, and the allow rules never
/// read the flag: an overflowed process is never allowed (R1).
#[test]
fn rtf9_overflow_blocks_and_never_allows() {
    for os in [WIN, LIN] {
        let p = proc(if os == WIN {
            "C:\\Users\\bob\\Downloads\\game.exe"
        } else {
            "/home/bob/Downloads/game"
        });
        let e = sha(
            entry(if os == WIN {
                "C:\\Windows\\System32\\cmd.exe"
            } else {
                "/usr/bin/vim"
            }),
            "1111",
        );
        assert!(
            !block_entry_matches(&e, &p, os, &[]),
            "the control: the entry matches nothing"
        );
        assert!(
            block_entry_matches(&e, &overflow(p.clone()), os, &[]),
            "a locked scan bound hides a named file, so fail closed (RTF9)"
        );
        assert!(
            !allow_entry_matches(&e, &overflow(p), os),
            "arg_overflow never allows (R1)"
        );
    }
}

/// Fix 6 (R43 addendum, 21 Nov 2026, R52): a Store update moves the app to a new versioned
/// package folder, and the allow entry used to need the exact path. Under
/// `Program Files\WindowsApps` the entry now matches by package name, publisher id and the exe
/// path inside the package: version 4.56 is allowed, version 4.57 of the same package still
/// matches, and a different package or publisher does not. The PE names of the exe still count.
#[test]
fn r43_store_app_update_keeps_the_allow_entry() {
    use exile_core::matching::allow_entry_matches_in;
    const WINDIR: &str = r"C:\Windows";
    let e = pe(
        entry(
            r"C:\Program Files\WindowsApps\Microsoft.BingNews_4.56.21872.0_x64__8wekyb3d8bbwe\Microsoft.Msn.News.exe",
        ),
        "Microsoft.Msn.News.exe",
        "Microsoft News",
    );
    let news = |path: &str| {
        with(
            proc(path),
            Some("Microsoft.Msn.News.exe"),
            Some("Microsoft News"),
        )
    };
    let v456 = news(
        r"C:\Program Files\WindowsApps\Microsoft.BingNews_4.56.21872.0_x64__8wekyb3d8bbwe\Microsoft.Msn.News.exe",
    );
    let v457 = news(
        r"C:\Program Files\WindowsApps\Microsoft.BingNews_4.57.30011.0_x64__8wekyb3d8bbwe\Microsoft.Msn.News.exe",
    );
    assert!(allow_entry_matches_in(&e, &v456, WIN, WINDIR));
    assert!(
        allow_entry_matches_in(&e, &v457, WIN, WINDIR),
        "the updated package still matches"
    );
    // The default-folder wrapper reads the same rule.
    assert!(allow_entry_matches(&e, &v457, WIN));
    // An update that also changed the architecture folder part still matches.
    let arm = news(
        r"C:\Program Files\WindowsApps\Microsoft.BingNews_4.57.30011.0_arm64__8wekyb3d8bbwe\Microsoft.Msn.News.exe",
    );
    assert!(allow_entry_matches_in(&e, &arm, WIN, WINDIR));
    // A user-writable flag (the platform's ancestor walk) does not ask for the old hash here:
    // only Windows writes WindowsApps.
    let mut flagged = v457.clone();
    flagged.file_user_writable = true;
    assert!(allow_entry_matches_in(&e, &flagged, WIN, WINDIR));

    // A different package, another publisher, another exe, or other PE names: no match.
    let weather = news(
        r"C:\Program Files\WindowsApps\Microsoft.BingWeather_4.57.30011.0_x64__8wekyb3d8bbwe\Microsoft.Msn.News.exe",
    );
    let publisher = news(
        r"C:\Program Files\WindowsApps\Microsoft.BingNews_4.57.30011.0_x64__aaaaaaaaaaaaa\Microsoft.Msn.News.exe",
    );
    let other_exe = news(
        r"C:\Program Files\WindowsApps\Microsoft.BingNews_4.57.30011.0_x64__8wekyb3d8bbwe\Other.exe",
    );
    let other_pe = with(
        proc(
            r"C:\Program Files\WindowsApps\Microsoft.BingNews_4.57.30011.0_x64__8wekyb3d8bbwe\Microsoft.Msn.News.exe",
        ),
        Some("game.exe"),
        Some("Game"),
    );
    // Another exe of the same package is the same app as a helper (R30), as before the fix
    // for one version folder; now also across versions.
    assert!(allow_entry_matches_in(&e, &other_exe, WIN, WINDIR));
    for p in [&weather, &publisher, &other_pe] {
        assert!(
            !allow_entry_matches_in(&e, p, WIN, WINDIR),
            "{} must not match",
            p.path
        );
    }
    // The same package layout outside the real WindowsApps folder is an ordinary path: a
    // folder a user made cannot borrow the rule.
    let fake = news(
        r"C:\Users\bob\WindowsApps\Microsoft.BingNews_4.57.30011.0_x64__8wekyb3d8bbwe\Microsoft.Msn.News.exe",
    );
    assert!(!allow_entry_matches_in(&e, &fake, WIN, WINDIR));
    let fake_root = news(
        r"C:\Program Files\WindowsApps\..\..\Users\bob\Microsoft.BingNews_4.57.30011.0_x64__8wekyb3d8bbwe\Microsoft.Msn.News.exe",
    );
    assert!(!allow_entry_matches_in(&e, &fake_root, WIN, WINDIR));
}

/// Fix 4 (R52): the shared-folder rule reads the real Windows folder and its drive.
#[test]
fn r30_shared_folders_follow_the_windows_folder() {
    use exile_core::matching::is_shared_folder_in;
    assert!(is_shared_folder_in(
        r"D:\Windows\System32",
        WIN,
        r"D:\Windows"
    ));
    assert!(is_shared_folder_in(r"D:\Program Files", WIN, r"D:\Windows"));
    assert!(is_shared_folder_in(
        r"D:\Users\bob\Downloads",
        WIN,
        r"D:\Windows"
    ));
    assert!(!is_shared_folder_in(
        r"C:\Windows\System32",
        WIN,
        r"D:\Windows"
    ));
    assert!(is_shared_folder_in(
        r"C:\Windows\System32",
        WIN,
        r"C:\Windows"
    ));
    // An unreadable folder falls back to the stock C:\Windows.
    assert!(is_shared_folder_in(r"C:\Windows\System32", WIN, ""));
}

/// R43 addendum (11 Dec 2026), live bug: GitHub Desktop is on the allow list as its Squirrel
/// launcher (`AppData\Local\GitHubDesktop\GitHubDesktop.exe`, what its Start menu shortcut
/// names). The launcher starts `app-3.7.2\GitHubDesktop.exe`, another file with a window,
/// and the allow list closed it (laptop log, 11 Dec 2026 19:53:25). The values are the
/// laptop's. A file signed by the same publisher with the same PE names in the entry's
/// folder or below it is the same app; anything less still closes.
#[test]
fn r43_signed_launcher_entry_keeps_its_real_program() {
    const GH: &str = "C=US, S=California, L=San Francisco, O=\"GitHub, Inc.\", CN=\"GitHub, Inc.\"";
    let root = "C:\\Users\\shree\\AppData\\Local\\GitHubDesktop";
    let mut launcher = pe(
        sha(
            entry(&format!("{root}\\GitHubDesktop.exe")),
            "1b3406a0d5914d29abe5675eeed404eb1679b126cae49d4330d7e52fe8eddc54",
        ),
        "electron.exe",
        "GitHub Desktop",
    );
    launcher.signer = Some(GH.to_string());
    let running = |path: &str, signer: Option<&str>, product: &str| {
        let mut p = writable(with_sha(
            with(proc(path), Some("electron.exe"), Some(product)),
            "ee58525bef07aff17ab974168a3d20dbffb60c2c84573ac88206f51078d35908",
        ));
        p.signer = signer.map(str::to_string);
        p
    };
    let app = format!("{root}\\app-3.7.2\\GitHubDesktop.exe");

    // The bug: the real program, same publisher and PE names, below the launcher's folder.
    assert!(allow_entry_matches(
        &launcher,
        &running(&app, Some(GH), "GitHub Desktop"),
        WIN
    ));
    // After the next Squirrel update too.
    assert!(allow_entry_matches(
        &launcher,
        &running(
            &format!("{root}\\app-3.8.0\\GitHubDesktop.exe"),
            Some(GH),
            "GitHub Desktop"
        ),
        WIN
    ));
    // Unsigned, or signed by someone else, or another product: RT1-11, still closed.
    assert!(!allow_entry_matches(
        &launcher,
        &running(&app, None, "GitHub Desktop"),
        WIN
    ));
    assert!(!allow_entry_matches(
        &launcher,
        &running(&app, Some(""), "GitHub Desktop"),
        WIN
    ));
    assert!(!allow_entry_matches(
        &launcher,
        &running(
            &app,
            Some("CN=Someone Else, O=Someone Else, C=US"),
            "GitHub Desktop"
        ),
        WIN
    ));
    assert!(!allow_entry_matches(
        &launcher,
        &running(&app, Some(GH), "Some Game"),
        WIN
    ));
    let mut other_name = running(&app, Some(GH), "GitHub Desktop");
    other_name.original_filename = Some("game.exe".to_string());
    assert!(!allow_entry_matches(&launcher, &other_name, WIN));
    // Outside the app's folder: a sibling folder, or a prefix that is not a folder.
    assert!(!allow_entry_matches(
        &launcher,
        &running(
            "C:\\Users\\shree\\AppData\\Local\\Other\\GitHubDesktop.exe",
            Some(GH),
            "GitHub Desktop"
        ),
        WIN
    ));
    assert!(!allow_entry_matches(
        &launcher,
        &running(
            "C:\\Users\\shree\\AppData\\Local\\GitHubDesktopX\\GitHubDesktop.exe",
            Some(GH),
            "GitHub Desktop"
        ),
        WIN
    ));
    // An entry with no recorded publisher keeps the exact-file rule for other files.
    let mut unrecorded = launcher.clone();
    unrecorded.signer = None;
    assert!(!allow_entry_matches(
        &unrecorded,
        &running(&app, Some(GH), "GitHub Desktop"),
        WIN
    ));
    // An entry without a product name never takes another file by signature.
    let mut nameless = launcher.clone();
    nameless.product_name = None;
    assert!(!allow_entry_matches(
        &nameless,
        &running(&app, Some(GH), "GitHub Desktop"),
        WIN
    ));
    // A shared folder (AppData\Local itself) never groups.
    let mut loose = launcher.clone();
    loose.path = "C:\\Users\\shree\\AppData\\Local\\GitHubDesktop.exe".to_string();
    assert!(!allow_entry_matches(
        &loose,
        &running(&app, Some(GH), "GitHub Desktop"),
        WIN
    ));
    // Linux never matches by signature.
    assert!(!allow_entry_matches(
        &launcher,
        &running(&app, Some(GH), "GitHub Desktop"),
        LIN
    ));
}

/// R43 addendum (11 Dec 2026): an entry made from a Squirrel `app-<version>` folder (the
/// picker's Update.exe path, such as Discord) still matches after the next Squirrel update,
/// which moves the app to a sibling `app-<version>` folder. Signed, same publisher and PE
/// names only.
#[test]
fn r43_signed_squirrel_entry_survives_a_version_folder_move() {
    const DC: &str = "CN=Discord Inc., O=Discord Inc., L=San Francisco, S=California, C=US";
    let root = "C:\\Users\\shree\\AppData\\Local\\Discord";
    let mut e = pe(
        sha(entry(&format!("{root}\\app-1.0.9001\\Discord.exe")), "aa"),
        "Discord.exe",
        "Discord",
    );
    e.signer = Some(DC.to_string());
    let next = |path: &str, signer: Option<&str>| {
        let mut p = writable(with_sha(
            with(proc(path), Some("Discord.exe"), Some("Discord")),
            "bb",
        ));
        p.signer = signer.map(str::to_string);
        p
    };
    assert!(allow_entry_matches(
        &e,
        &next(&format!("{root}\\app-1.0.9002\\Discord.exe"), Some(DC)),
        WIN
    ));
    assert!(!allow_entry_matches(
        &e,
        &next(&format!("{root}\\app-1.0.9002\\Discord.exe"), None),
        WIN
    ));
    // A folder that only looks like a version folder does not widen the entry.
    let mut odd = e.clone();
    odd.path = format!("{root}\\app-beta\\Discord.exe");
    assert!(!allow_entry_matches(
        &odd,
        &next(&format!("{root}\\app-1.0.9002\\Discord.exe"), Some(DC)),
        WIN
    ));
}
