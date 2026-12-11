//! App matching (R30, R43). Allow rules fail closed on a user-writable file (RT1-11),
//! helpers carry the R30 grouping (RT1-01), and script hosts are blocked by the script
//! they run from their command line (RT1-02). The ELF loader is a host (RT2-01), and
//! a renamed host is still one through its PE name or its hash (RT2-03).

use crate::model::{AppEntry, Os, ProcessInfo, DEFAULT_WINDOWS_DIR};

/// The Windows folder and the system drive, lower case with `\` separators and no trailing
/// separator, from the folder the platform read (`C:\Windows` -> `c:\windows`, `c:`). A
/// value that is not a drive path (empty, a UNC path) falls back to [`DEFAULT_WINDOWS_DIR`].
pub(crate) struct WinRoots {
    pub windows: String,
    pub drive: String,
}

pub(crate) fn win_roots(windows_dir: &str) -> WinRoots {
    let pick = |d: &str| {
        let t = norm_windows(d);
        let t = t.trim_end_matches('\\').to_string();
        let b = t.as_bytes();
        let ok = b.len() >= 4 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
        ok.then_some(t)
    };
    let windows = pick(windows_dir)
        .or_else(|| pick(DEFAULT_WINDOWS_DIR))
        .unwrap_or_default();
    let drive = windows.get(..2).unwrap_or_default().to_string();
    WinRoots { windows, drive }
}

/// On Windows paths compare after replacing `/` with `\` and lower-casing; on Linux exactly.
/// Public so the service can compare a change's entry paths with the stored ones the same
/// way the matching here does (RT6W-03).
pub fn path_eq(a: &str, b: &str, os: Os) -> bool {
    match os {
        Os::Windows => norm_windows(a) == norm_windows(b),
        Os::Linux => a == b,
    }
}

fn norm_windows(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

fn ci_eq(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn sha_eq(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => ci_eq(x, y),
        _ => false,
    }
}

/// The folder part of a file path, separators normalized, trailing separators trimmed.
/// `None` when the path has no folder (a bare name or a bare drive/root).
fn folder_of(path: &str, os: Os) -> Option<String> {
    let sep = match os {
        Os::Windows => '\\',
        Os::Linux => '/',
    };
    let t: String = match os {
        Os::Windows => norm_windows(path).trim_end_matches(sep).to_string(),
        Os::Linux => path.trim_end_matches(sep).to_string(),
    };
    if t.is_empty() {
        return Some(String::new()); // "/" on Linux is its own folder
    }
    let idx = t.rfind(sep)?;
    Some(if idx == 0 {
        sep.to_string()
    } else {
        t[..idx].to_string()
    })
}

/// Every PE name stored on the entry (when `Some`) equals the process's, case-insensitive.
fn entry_pe_names_match(entry: &AppEntry, p: &ProcessInfo) -> bool {
    if let Some(of) = &entry.original_filename {
        match &p.original_filename {
            Some(x) if ci_eq(of, x) => {}
            _ => return false,
        }
    }
    if let Some(pn) = &entry.product_name {
        match &p.product_name {
            Some(x) if ci_eq(pn, x) => {}
            _ => return false,
        }
    }
    true
}

/// R43 addendum (27 Nov 2026): a user-writable allowed app that updated itself. Its new
/// file has a new SHA-256, but it is still the same app when, on Windows:
/// - the running file has a valid signature whose root is in the machine store
///   (`ProcessInfo::signer`, set by the platform), and
/// - the entry names a product (a non-empty `ProductName`), and the caller then checks that
///   the PE names are equal (they sit inside the signed part of the file), and
/// - when the entry recorded its publisher, the publisher is the same.
///
/// An unsigned file keeps the RT1-11 rule: only the exact file matches.
fn signed_update(entry: &AppEntry, p: &ProcessInfo, os: Os) -> bool {
    if os != Os::Windows {
        return false;
    }
    let Some(now) = p.signer.as_deref().filter(|s| !s.is_empty()) else {
        return false;
    };
    if !entry
        .product_name
        .as_deref()
        .is_some_and(|n| !n.trim().is_empty())
    {
        return false;
    }
    match entry.signer.as_deref() {
        Some(was) => was == now,
        None => true,
    }
}

/// A blocklist pair value: `Some`, non-empty on both sides, and equal case-insensitive.
fn pe_pair_eq(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => !x.is_empty() && !y.is_empty() && ci_eq(x, y),
        _ => false,
    }
}

/// R30 helper rule: the process runs from the entry's folder or a subfolder of it,
/// and that folder is not shared. The entry's own exe always goes through rule (a).
/// RT1-01: the attacker owns the folder they installed into, so a helper whose own
/// file the user can write is never grouped; there only the exact entry allows.
fn helper_matches(entry: &AppEntry, p: &ProcessInfo, os: Os, windows_dir: &str) -> bool {
    if p.file_user_writable {
        return false;
    }
    if path_eq(&entry.path, &p.path, os) {
        return false;
    }
    let Some(folder) = folder_of(&entry.path, os) else {
        return false;
    };
    if folder.is_empty() || is_shared_folder_in(&folder, os, windows_dir) {
        return false;
    }
    let Some(p_dir) = folder_of(&p.path, os) else {
        return false;
    };
    if p_dir == folder {
        return true;
    }
    let mut prefix = folder;
    if !prefix.ends_with('\\') && !prefix.ends_with('/') {
        prefix.push(match os {
            Os::Windows => '\\',
            Os::Linux => '/',
        });
    }
    p_dir.starts_with(&prefix)
}

/// RT6W-04: the block side of the R30 grouping (RT1-01 never added it there). Any process
/// from the entry's folder or a subfolder of it goes with the blocked app. Unlike the allow
/// side (RT1-01), a helper whose own file the user can write is blocked too: the block side
/// only ever blocks more, which is the safe miss.
fn block_helper_matches(entry: &AppEntry, p: &ProcessInfo, os: Os, windows_dir: &str) -> bool {
    if path_eq(&entry.path, &p.path, os) {
        return false; // rule (a) already read the exact path
    }
    let Some(folder) = folder_of(&entry.path, os) else {
        return false;
    };
    if folder.is_empty() || is_shared_folder_in(&folder, os, windows_dir) {
        return false;
    }
    let Some(p_dir) = folder_of(&p.path, os) else {
        return false;
    };
    if p_dir == folder {
        return true;
    }
    let mut prefix = folder;
    if !prefix.ends_with('\\') && !prefix.ends_with('/') {
        prefix.push(match os {
            Os::Windows => '\\',
            Os::Linux => '/',
        });
    }
    p_dir.starts_with(&prefix)
}

/// True when an allowlist entry allows this process (R43; R30 helpers in a private folder),
/// with the stock Windows folder. The service calls [`allow_entry_matches_in`].
pub fn allow_entry_matches(entry: &AppEntry, p: &ProcessInfo, os: Os) -> bool {
    allow_entry_matches_in(entry, p, os, DEFAULT_WINDOWS_DIR)
}

/// True when an allowlist entry allows this process (R43; R30 helpers in a private folder).
/// `windows_dir` is the real Windows folder (unused on Linux).
pub fn allow_entry_matches_in(
    entry: &AppEntry,
    p: &ProcessInfo,
    os: Os,
    windows_dir: &str,
) -> bool {
    // Store apps (R43 addendum, 21 Nov 2026): a Store update moves the app to a new versioned
    // package folder under `<drive>\Program Files\WindowsApps`. Both sides there compare by
    // package name, resource id and publisher id, then by the exe path inside the package;
    // version and architecture do not count. Only Windows (TrustedInstaller) writes that
    // folder, so the RT1-11 hash rule for user-writable files does not apply. The exe itself
    // still needs equal PE names (R43); a helper elsewhere in the entry's package folder is
    // the same app (R30).
    if os == Os::Windows {
        if let (Some((entry_pkg, entry_inner)), Some((p_pkg, p_inner))) = (
            store_app_key(&entry.path, windows_dir),
            store_app_key(&p.path, windows_dir),
        ) {
            if entry_pkg != p_pkg {
                return false;
            }
            if entry_inner == p_inner {
                return entry_pe_names_match(entry, p);
            }
            return match entry_inner.rfind('\\') {
                None => true, // the entry sits at the package root: the whole package
                Some(i) => p_inner.starts_with(&entry_inner[..=i]),
            };
        }
    }
    if path_eq(&entry.path, &p.path, os) {
        // RT1-11: when the running file is user-writable, the stored SHA-256 must equal the
        // process's SHA-256 on both systems. A missing hash on either side means no match
        // (fail closed); `sha_eq` is false unless both sides hold one.
        if p.file_user_writable && !sha_eq(&entry.sha256, &p.sha256) && !signed_update(entry, p, os)
        {
            return false;
        }
        // Not user-writable keeps today's rule: PE names on Windows, the path alone on Linux.
        return match os {
            Os::Windows => entry_pe_names_match(entry, p),
            Os::Linux => true,
        };
    }
    helper_matches(entry, p, os, windows_dir)
        || signed_app_folder_matches(entry, p, os, windows_dir)
}

/// R43 addendum (11 Dec 2026): a signed app in a user-writable folder that runs its real
/// program from another file of its own folder. GitHub Desktop's Start menu shortcut and
/// list entry name the Squirrel launcher `AppData\Local\GitHubDesktop\GitHubDesktop.exe`;
/// the launcher starts `app-3.7.2\GitHubDesktop.exe`, a different file, which shows the
/// window, so the allow list closed it. RT1-11 keeps the R30 folder tie off for a
/// user-writable file, so a file the user dropped in the folder does not pass. A signature
/// does: the process is the same app when, on Windows,
/// - the entry recorded its publisher and the running file has a valid signature, rooted in
///   the machine store, from that same publisher (`ProcessInfo::signer`),
/// - the entry names a product and both PE names are equal (they sit inside the signed
///   part of the file, so another program of the same publisher does not pass), and
/// - the file is in the entry's folder or below it, and that folder is not shared. When the
///   entry itself sits in a Squirrel `app-<version>` folder, its app folder is the one above,
///   so the next Squirrel update (`app-3.7.3`) still matches.
///
/// An entry with no recorded publisher, an unsigned file and Linux keep the RT1-11 rule.
fn signed_app_folder_matches(entry: &AppEntry, p: &ProcessInfo, os: Os, windows_dir: &str) -> bool {
    if os != Os::Windows || !p.file_user_writable {
        return false; // a file the user cannot write already goes through `helper_matches`
    }
    let (Some(was), Some(now)) = (
        entry.signer.as_deref().filter(|s| !s.is_empty()),
        p.signer.as_deref().filter(|s| !s.is_empty()),
    ) else {
        return false;
    };
    if was != now
        || !entry
            .product_name
            .as_deref()
            .is_some_and(|n| !n.trim().is_empty())
        || !entry_pe_names_match(entry, p)
    {
        return false;
    }
    let Some(mut folder) = folder_of(&entry.path, os) else {
        return false;
    };
    if let Some((parent, last)) = folder.rsplit_once('\\') {
        if is_squirrel_version_folder(last) {
            folder = parent.to_string();
        }
    }
    if folder.is_empty() || is_shared_folder_in(&folder, os, windows_dir) {
        return false;
    }
    let Some(p_dir) = folder_of(&p.path, os) else {
        return false;
    };
    p_dir == folder || p_dir.starts_with(&format!("{folder}\\"))
}

/// A Squirrel version folder name: `app-` and numbers split by `.` or `-` (`app-3.7.2`).
fn is_squirrel_version_folder(name: &str) -> bool {
    name.strip_prefix("app-").is_some_and(|v| {
        !v.is_empty()
            && v.split(['.', '-'])
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// The version-free key of a Store app path (R43 addendum): `None` unless `path` lies inside
/// a package folder of `<system drive>\Program Files\WindowsApps`. A package folder is
/// `Name_Version_Arch_ResourceId_PublisherId`; the key is the pair (`name_resource_publisher`,
/// the lower-case path inside the package). A path with an empty, `.` or `..` part, or a
/// folder that is not a package full name (`Deleted`, `MutableBackup`), has no key.
pub fn store_app_key(path: &str, windows_dir: &str) -> Option<(String, String)> {
    let roots = win_roots(windows_dir);
    if roots.drive.is_empty() {
        return None;
    }
    let low = norm_windows(path);
    let root = format!("{}\\program files\\windowsapps\\", roots.drive);
    let rest = low.strip_prefix(&root)?;
    if rest
        .split('\\')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }
    let (package, inner) = rest.split_once('\\')?;
    let parts: Vec<&str> = package.split('_').collect();
    let [name, version, _arch, resource, publisher] = parts.as_slice() else {
        return None;
    };
    let version_ok = version.split('.').count() == 4
        && version
            .split('.')
            .all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
    if name.is_empty() || publisher.is_empty() || !version_ok {
        return None;
    }
    Some((format!("{name}_{resource}_{publisher}"), inner.to_string()))
}

/// A file name compare: case-insensitive on Windows, exact on Linux.
fn name_eq(a: &str, b: &str, os: Os) -> bool {
    match os {
        Os::Windows => ci_eq(a, b),
        Os::Linux => a == b,
    }
}

/// [`block_entry_matches_in`] with the stock Windows folder.
pub fn block_entry_matches(
    entry: &AppEntry,
    p: &ProcessInfo,
    os: Os,
    host_hashes: &[String],
) -> bool {
    block_entry_matches_in(entry, p, os, host_hashes, DEFAULT_WINDOWS_DIR)
}

/// True when a blocklist entry blocks this process (R43). `host_hashes` are the SHA-256
/// values of this machine's script hosts (RT2-03): a renamed interpreter is still a host
/// through its content, and the block side still reads the script from the command line.
/// `windows_dir` is the real Windows folder (unused on Linux).
pub fn block_entry_matches_in(
    entry: &AppEntry,
    p: &ProcessInfo,
    os: Os,
    host_hashes: &[String],
    windows_dir: &str,
) -> bool {
    // RTF9 (RT6W-02): the arg-file scan hit a bound and cannot say whether the
    // command line named a blocked file, so fail closed and block. Block side
    // only; allow_entry_matches must never read this flag (R1).
    if p.arg_overflow {
        return true;
    }
    if path_eq(&entry.path, &p.path, os) {
        return true;
    }
    if sha_eq(&entry.sha256, &p.sha256) {
        return true;
    }
    if pe_pair_eq(&entry.original_filename, &p.original_filename)
        && pe_pair_eq(&entry.product_name, &p.product_name)
    {
        return true;
    }
    if name_eq(&entry.name, &p.name, os) {
        return true;
    }
    // RTF5: a blocked file named anywhere on the command line blocks the process too.
    // The command line is user input and the arg files are block side only, so this can
    // only ever add blocking; the allow rules below never read `p.arg_files` (R1).
    for arg in &p.arg_files {
        // Path equal: the entry names the file the command line names, absolute on both.
        if path_eq(&entry.path, &arg.path, os) {
            return true;
        }
        // Name equal: the entry's file name is the file name of the arg file.
        if file_name_of(&arg.path, os).is_some_and(|n| name_eq(&entry.name, n, os)) {
            return true;
        }
        // Hash equal: both sides hold a SHA-256 and it is the same one.
        if sha_eq(&entry.sha256, &arg.sha256) {
            return true;
        }
    }
    // RT1-02: the process is a script host running a listed script from its command line.
    // RT6W-04: and any helper under the entry's private folder is blocked with the app.
    script_entry_matches(entry, p, os, host_hashes)
        || block_helper_matches(entry, p, os, windows_dir)
}

/// The file name part of a path, `None` when empty. Both separators count on Windows.
fn file_name_of(path: &str, os: Os) -> Option<&str> {
    let idx = match os {
        Os::Windows => path.rfind(['\\', '/']),
        Os::Linux => path.rfind('/'),
    };
    let name = match idx {
        Some(i) => &path[i + 1..],
        None => path, // a bare name
    };
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Known script hosts whose command line names the script they run (RT1-02).
const SCRIPT_HOSTS_LINUX: [&str; 11] = [
    "bash", "dash", "fish", "node", "perl", "python", "python3", "pwsh", "ruby", "sh", "zsh",
];

const SCRIPT_HOSTS_WINDOWS: [&str; 8] = [
    "cmd.exe",
    "cscript.exe",
    "node.exe",
    "powershell.exe",
    "pwsh.exe",
    "python.exe",
    "pythonw.exe",
    "wscript.exe",
];

/// Which rule reads the target a host runs (RT1-02, RT2-01, RT2-03).
#[derive(Clone, Copy, PartialEq, Eq)]
enum HostKind {
    /// Windows `cmd.exe`: the argument after `/c` or `/k`.
    Cmd,
    /// Windows PowerShell: the argument after `-File` when present, else the first
    /// non-option one.
    PowerShell,
    /// The Linux ELF loader (RT2-01): the program file it would run.
    Loader,
    /// Every other host: the first argument that is not an option.
    Generic,
}

/// True when this process is a script host (RT1-02, RT2-03): by file name, by PE
/// `OriginalFilename` on Windows, or by the SHA-256 of a host hashed at start.
pub fn is_script_host(p: &ProcessInfo, os: Os, host_hashes: &[String]) -> bool {
    host_kind(p, os, host_hashes).is_some()
}

/// How this process is a script host, or `None` when it is not one (RT2-03). The sources
/// are tried in order: the file name, then on Windows the PE `OriginalFilename`, then the
/// running file's SHA-256 against `host_hashes`, the hosts hashed once at start.
fn host_kind(p: &ProcessInfo, os: Os, host_hashes: &[String]) -> Option<HostKind> {
    if let Some(k) = host_kind_by_name(&p.name, os) {
        return Some(k);
    }
    if os == Os::Windows {
        if let Some(of) = &p.original_filename {
            if let Some(k) = host_kind_by_name(of, Os::Windows) {
                return Some(k);
            }
        }
    }
    match p.sha256.as_deref() {
        Some(found) if !found.is_empty() && host_hashes.iter().any(|h| ci_eq(h, found)) => {
            Some(HostKind::Generic)
        }
        _ => None,
    }
}

/// The host kind from a file name alone: exact on Linux, case-insensitive on Windows.
/// A name not in the loader or host lists, and not the versioned `python3.N` Python 3
/// name, is no host.
fn host_kind_by_name(name: &str, os: Os) -> Option<HostKind> {
    match os {
        Os::Linux => {
            if is_loader_name(name) {
                return Some(HostKind::Loader);
            }
            if SCRIPT_HOSTS_LINUX.contains(&name)
                || name
                    .strip_prefix("python3.")
                    .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            {
                return Some(HostKind::Generic);
            }
            None
        }
        Os::Windows => {
            if ci_eq(name, "cmd.exe") {
                return Some(HostKind::Cmd);
            }
            if ci_eq(name, "powershell.exe") || ci_eq(name, "pwsh.exe") {
                return Some(HostKind::PowerShell);
            }
            if SCRIPT_HOSTS_WINDOWS.iter().any(|h| ci_eq(h, name)) {
                return Some(HostKind::Generic);
            }
            None
        }
    }
}

/// The ELF loader, GNU or musl (RT2-01): a program exec'd through the loader reports the loader as
/// the exe, so the loader is a script host and its target is the program file it would run.
fn is_loader_name(name: &str) -> bool {
    matches!(
        name,
        "ld.so"
            | "ld-linux-x86-64.so.2"
            | "ld-linux.so.2"
            | "ld-linux-aarch64.so.1"
            | "ld-linux-armhf.so.3"
    ) || ((name.starts_with("ld-linux") || name.starts_with("ld-musl")) && name.contains(".so"))
}

/// Loader options that take a value (RT2-01); the target search skips them with their value.
const LOADER_VALUE_OPTS: [&str; 5] = [
    "--library-path",
    "--preload",
    "--argv0",
    "--audit",
    "--inhibit-rpath",
];

/// RT2-01: the loader's target is the first argument that is not an option. The options above
/// consume their value; `--opt=value` carries its own value and counts as a plain option.
fn loader_target(args: &[String]) -> Option<String> {
    let mut skip_value = false;
    for a in args {
        if skip_value {
            skip_value = false;
            continue;
        }
        if LOADER_VALUE_OPTS.contains(&a.as_str()) {
            skip_value = true;
            continue;
        }
        if a.is_empty() || a.starts_with('-') {
            continue;
        }
        return Some(a.clone());
    }
    None
}

/// True when the blocklist entry names the script this script-host process would run,
/// by path (same `path_eq` rules) or by file name (RT1-02). The command line is
/// user input: it can only ever add blocking, it never allows anything (R1).
fn script_entry_matches(entry: &AppEntry, p: &ProcessInfo, os: Os, host_hashes: &[String]) -> bool {
    let Some(target) = script_target(p, os, host_hashes) else {
        return false;
    };
    if path_eq(&entry.path, &target, os) {
        return true;
    }
    file_name_of(&target, os).is_some_and(|t| name_eq(&entry.name, t, os))
}

/// The script file a script-host process would run, from its command line (RT1-02):
/// the first argument after the host that is not an option. `cmd.exe` reads the
/// argument after `/c` or `/k`; PowerShell reads the argument after `-File` when
/// present, else its first non-option argument; the ELF loader reads the program
/// it would run, after skipping its value-taking options (RT2-01). `None` when
/// there is no script.
pub fn script_target(p: &ProcessInfo, os: Os, host_hashes: &[String]) -> Option<String> {
    if p.cmdline.len() < 2 {
        return None;
    }
    let kind = host_kind(p, os, host_hashes)?;
    let args = &p.cmdline[1..];
    let target = match kind {
        HostKind::Cmd => cmd_target(args),
        HostKind::PowerShell => powershell_target(args),
        HostKind::Loader => loader_target(args),
        HostKind::Generic => match os {
            Os::Windows => option_free_target(args, &['-', '/']),
            Os::Linux => option_free_target(args, &['-']),
        },
    };
    // Paths reach the command line quoted and spaced; take the bare path.
    target.map(|t| t.trim().trim_matches('"').to_string())
}

/// `cmd.exe`: the argument after `/c` or `/k`, also in the attached form `/c<x>`.
/// With neither, the first non-option argument.
fn cmd_target(args: &[String]) -> Option<String> {
    for (i, a) in args.iter().enumerate() {
        let la = a.to_lowercase();
        for key in ["/c", "/k"] {
            if la == key {
                return args.get(i + 1).cloned();
            }
            if la.starts_with(key) && la.len() > 2 {
                return Some(a[2..].to_string());
            }
        }
    }
    option_free_target(args, &['-', '/'])
}

/// PowerShell: the argument after `-File` when present, else the first non-option one.
fn powershell_target(args: &[String]) -> Option<String> {
    for (i, a) in args.iter().enumerate() {
        if a.eq_ignore_ascii_case("-file") {
            return args.get(i + 1).cloned();
        }
    }
    option_free_target(args, &['-'])
}

/// The first argument that does not start with one of the option prefixes, when
/// non-empty. On Linux an option starts with `-`; a `/` argument is a script path.
/// On Windows the hosts this reads also write `/`-style options (`/c`, `//nologo`).
fn option_free_target(args: &[String], prefixes: &[char]) -> Option<String> {
    args.iter()
        .find(|a| !a.is_empty() && !a.starts_with(prefixes))
        .cloned()
}

/// True when `dir` is a shared folder where only exact paths match (see DECISIONS.md), with
/// the stock Windows folder. The policy calls [`is_shared_folder_in`].
pub fn is_shared_folder(dir: &str, os: Os) -> bool {
    is_shared_folder_in(dir, os, DEFAULT_WINDOWS_DIR)
}

/// True when `dir` is a shared folder where only exact paths match (see DECISIONS.md).
/// `windows_dir` is the real Windows folder; its drive is the system drive that holds
/// Program Files, ProgramData and Users (unused on Linux).
pub fn is_shared_folder_in(dir: &str, os: Os, windows_dir: &str) -> bool {
    match os {
        Os::Windows => is_shared_folder_windows(dir, windows_dir),
        Os::Linux => is_shared_folder_linux(dir),
    }
}

fn is_shared_folder_windows(dir: &str, windows_dir: &str) -> bool {
    let t = norm_windows(dir);
    let t = t.trim_end_matches('\\');
    if t.is_empty() || (!t.contains('\\') && t.ends_with(':')) {
        return true; // a drive root like `C:\`
    }
    let roots = win_roots(windows_dir);
    if t.strip_prefix(roots.windows.as_str())
        .is_some_and(|r| r.is_empty() || r.starts_with('\\'))
    {
        return true; // the Windows folder and every folder under it
    }
    let drive = roots.drive.as_str();
    if let Some(rest) = t.strip_prefix(drive) {
        if matches!(
            rest,
            "\\program files" | "\\program files (x86)" | "\\programdata"
        ) {
            return true;
        }
    }
    let Some(rest) = t
        .strip_prefix(drive)
        .and_then(|r| r.strip_prefix("\\users\\"))
    else {
        return false;
    };
    match rest.find('\\') {
        None => true, // `C:\Users\<u>`
        Some(i) => matches!(
            &rest[i + 1..],
            "downloads"
                | "desktop"
                | "documents"
                | "appdata\\local"
                | "appdata\\roaming"
                | "appdata\\local\\programs"
                | "appdata\\local\\temp"
        ),
    }
}

fn is_shared_folder_linux(dir: &str) -> bool {
    const EXACT: [&str; 11] = [
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        "/usr/lib",
        "/usr/libexec",
        "/usr/games",
        "/opt",
        "/tmp",
        "/snap/bin",
    ];
    let t = dir.trim_end_matches('/');
    if t.is_empty() {
        return true; // "/"
    }
    if EXACT.contains(&t) {
        return true;
    }
    let Some(rest) = t.strip_prefix("/home/") else {
        return false;
    };
    match rest.find('/') {
        None => true, // /home/<u>
        Some(i) => matches!(
            &rest[i + 1..],
            "Downloads" | "Desktop" | "Documents" | ".local/bin"
        ),
    }
}
