//! Chrome detection and the allowed-install check (R44, R29, R28 core part).

use lockdown_core::chrome::{chrome_is_allowed, is_chrome};
use lockdown_core::model::{AppEntry, Os, ProcessInfo};

/// SHA-256 values the service found on installed Chrome binaries (lower-case hex).
const KNOWN_HASHES: [&str; 2] = [
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
];

fn proc(path: &str, name: &str) -> ProcessInfo {
    ProcessInfo {
        pid: 100,
        ppid: 4,
        path: path.to_string(),
        name: name.to_string(),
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

fn entry(path: &str, name: &str) -> AppEntry {
    AppEntry {
        path: path.to_string(),
        name: name.to_string(),
        original_filename: None,
        product_name: None,
        sha256: None,
        size: None,
        signer: None,
    }
}

#[test]
fn r44_chrome_detection() {
    let known: Vec<String> = KNOWN_HASHES.iter().map(|h| h.to_string()).collect();

    // The installed Windows binary carries both PE names.
    let installed_path = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let mut installed = proc(installed_path, "chrome.exe");
    installed.original_filename = Some("chrome.exe".into());
    installed.product_name = Some("Google Chrome".into());
    assert!(is_chrome(&installed, &known, Os::Windows));

    // The PE names decide, so letter case does not matter on Windows.
    let mut upper = installed.clone();
    upper.product_name = Some("GOOGLE CHROME".into());
    upper.original_filename = Some("CHROME.EXE".into());
    assert!(is_chrome(&upper, &known, Os::Windows));

    // Renamed to notes.exe: the OriginalFilename inside the file still says chrome.exe (R29).
    let mut renamed = proc(r"C:\Users\shree\Downloads\notes.exe", "notes.exe");
    renamed.original_filename = Some("chrome.exe".into());
    assert!(is_chrome(&renamed, &known, Os::Windows));

    // Renamed with the PE names gone: only the known hash gives it away.
    let mut hashed = proc(r"C:\Users\shree\Downloads\notes.exe", "notes.exe");
    hashed.sha256 = Some(KNOWN_HASHES[0].to_string());
    assert!(is_chrome(&hashed, &known, Os::Windows));

    // A profile flag does not make it a different app (R44).
    let mut profile_two = installed.clone();
    profile_two.cmdline = vec![
        installed_path.to_string(),
        "--profile-directory=\"Profile 2\"".to_string(),
    ];
    assert!(is_chrome(&profile_two, &known, Os::Windows));

    // A private user-data-dir does not either; the binary is still Chrome.
    let mut own_data_dir = installed.clone();
    own_data_dir.cmdline = vec![
        installed_path.to_string(),
        "--user-data-dir=D:\\PortableApps\\GoogleChromePortable\\Data\\profile".to_string(),
    ];
    assert!(is_chrome(&own_data_dir, &known, Os::Windows));

    // Edge shares the Chromium engine but is not Chrome.
    let mut edge = proc(
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "msedge.exe",
    );
    edge.original_filename = Some("msedge.exe".into());
    edge.product_name = Some("Microsoft Edge".into());
    assert!(!is_chrome(&edge, &known, Os::Windows));

    // Linux: the plain binary and the distro wrapper name.
    let linux_chrome = proc("/opt/google/chrome/chrome", "chrome");
    assert!(is_chrome(&linux_chrome, &known, Os::Linux));
    let stable = proc("/usr/bin/google-chrome-stable", "google-chrome-stable");
    assert!(is_chrome(&stable, &known, Os::Linux));

    // A renamed Linux copy that only the known hash identifies.
    let mut linux_hashed = proc("/home/shree/bin/notes", "notes");
    linux_hashed.sha256 = Some(KNOWN_HASHES[1].to_string());
    assert!(is_chrome(&linux_hashed, &known, Os::Linux));

    // Near misses stay outside.
    let firefox = proc("/usr/bin/firefox", "firefox");
    assert!(!is_chrome(&firefox, &known, Os::Linux));
    let chromium = proc("/usr/bin/chromium", "chromium");
    assert!(!is_chrome(&chromium, &known, Os::Linux));
}

#[test]
fn r29_chrome_copies_blocked() {
    // The portable layout is Chrome by its file name alone, with no known hashes at all (R29).
    let portable_path = r"D:\PortableApps\GoogleChromePortable\App\Chrome-bin\chrome.exe";
    let portable = proc(portable_path, "chrome.exe");
    assert!(is_chrome(&portable, &[], Os::Windows));

    // The owner allowed exactly the installed Chrome (R28).
    let installed_path = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let allowed = vec![entry(installed_path, "chrome.exe")];

    let mut installed = proc(installed_path, "chrome.exe");
    installed.original_filename = Some("chrome.exe".into());
    installed.product_name = Some("Google Chrome".into());
    assert!(chrome_is_allowed(&installed, &allowed, Os::Windows));

    // A copy of the same binary at another path stays disallowed (R29).
    let mut copy = proc(portable_path, "chrome.exe");
    copy.original_filename = Some("chrome.exe".into());
    copy.product_name = Some("Google Chrome".into());
    assert!(!chrome_is_allowed(&copy, &allowed, Os::Windows));

    // The Windows match ignores letter case and accepts / as a separator.
    let sloppy = proc(
        "c:/program files/GOOGLE/Chrome/APPLICATION/chrome.EXE",
        "chrome.exe",
    );
    assert!(chrome_is_allowed(&sloppy, &allowed, Os::Windows));

    // On Linux the path must match exactly.
    let linux_allowed = vec![entry("/opt/google/chrome/chrome", "chrome")];
    let linux_run = proc("/opt/google/chrome/chrome", "chrome");
    assert!(chrome_is_allowed(&linux_run, &linux_allowed, Os::Linux));
    let linux_copy = proc("/home/shree/Downloads/chrome", "chrome");
    assert!(!chrome_is_allowed(&linux_copy, &linux_allowed, Os::Linux));
}

#[test]
fn rt5w06_chrome_allowed_needs_sha_when_user_writable() {
    // The owner's own portable copy sits where the user can write it; the allow entry
    // carries its SHA-256 (stored upper-case, the runtime value is lower-case).
    let path = r"C:\Users\shree\Downloads\chrome.exe";
    const SHA_UPPER: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    let mut allowed = entry(path, "chrome.exe");
    allowed.sha256 = Some(SHA_UPPER.to_string());
    let allowed = vec![allowed];

    // The same bytes at the allowed path: allowed.
    let mut running = proc(path, "chrome.exe");
    running.file_user_writable = true;
    running.sha256 = Some(SHA_UPPER.to_lowercase());
    assert!(chrome_is_allowed(&running, &allowed, Os::Windows));

    // The file was swapped for other bytes: not allowed.
    let mut swapped = running.clone();
    swapped.sha256 = Some("f".repeat(64));
    assert!(!chrome_is_allowed(&swapped, &allowed, Os::Windows));

    // The entry has no stored sha: fail closed, the writable path never matches.
    let mut no_entry_sha = entry(path, "chrome.exe");
    no_entry_sha.sha256 = None;
    assert!(!chrome_is_allowed(&running, &[no_entry_sha], Os::Windows));

    // The process hash is unknown: the same fail-close.
    let mut unknown = running.clone();
    unknown.sha256 = None;
    assert!(!chrome_is_allowed(&unknown, &allowed, Os::Windows));

    // The same shape on Linux: a writable path with other bytes is not allowed either.
    let linux_path = "/home/shree/Downloads/chrome";
    let mut linux_allowed = entry(linux_path, "chrome");
    linux_allowed.sha256 = Some(SHA_UPPER.to_string());
    let linux_allowed = vec![linux_allowed];
    let mut linux_running = proc(linux_path, "chrome");
    linux_running.file_user_writable = true;
    linux_running.sha256 = Some("c".repeat(64));
    assert!(!chrome_is_allowed(
        &linux_running,
        &linux_allowed,
        Os::Linux
    ));
    linux_running.sha256 = Some(SHA_UPPER.to_lowercase());
    assert!(chrome_is_allowed(&linux_running, &linux_allowed, Os::Linux));

    // An administrator-owned path needs no sha: today's rule stays (R28).
    let installed_path = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let allowed_no_sha = vec![entry(installed_path, "chrome.exe")];
    let installed = proc(installed_path, "chrome.exe");
    assert!(chrome_is_allowed(&installed, &allowed_no_sha, Os::Windows));
}
