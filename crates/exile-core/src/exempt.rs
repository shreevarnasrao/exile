//! System processes that are never blocked (R45). Admin and kill tools are NOT here.

use crate::matching::{is_script_host, win_roots};
use crate::model::{Os, ProcessInfo, DEFAULT_WINDOWS_DIR, SESSION_UNKNOWN};

/// [`is_system_exempt_in`] with the stock Windows folder.
pub fn is_system_exempt(p: &ProcessInfo, os: Os, install_dir: &str) -> bool {
    is_system_exempt_in(p, os, install_dir, DEFAULT_WINDOWS_DIR)
}

/// `install_dir` is Exile's own install folder; its files are exempt. `windows_dir` is the
/// real Windows folder the platform read (unused on Linux).
pub fn is_system_exempt_in(p: &ProcessInfo, os: Os, install_dir: &str, windows_dir: &str) -> bool {
    if p.session == 0 || !is_enforceable(p, os) {
        return true;
    }
    match os {
        Os::Windows => {
            let path = p.path.to_lowercase().replace('/', "\\");
            let dir = install_dir.to_lowercase().replace('/', "\\");
            if under_dir(&path, &dir, '\\') {
                return true;
            }
            let windows = win_roots(windows_dir).windows;
            let Some(in_windows) = path
                .strip_prefix(windows.as_str())
                .and_then(|r| r.strip_prefix('\\'))
            else {
                return false;
            };
            if WINDOWS_EXACT.contains(&in_windows) {
                return true;
            }
            if let Some(rest) = in_windows.strip_prefix("system32\\") {
                if WINDOWS_SYSTEM32.contains(&rest) {
                    return true;
                }
            }
            under_dir(in_windows, "systemapps", '\\')
                && WINDOWS_SYSTEMAPP.contains(&file_name_of(in_windows))
        }
        Os::Linux => {
            if under_dir(&p.path, install_dir, '/') {
                return true;
            }
            if LINUX_DIRS.iter().any(|d| under_dir(&p.path, d, '/')) {
                return true;
            }
            match p.path.strip_prefix("/usr/bin/") {
                Some(rest) => LINUX_USR_BIN.contains(&rest),
                None => false,
            }
        }
    }
}

/// R45 addendum (21 Nov 2026): a process the platform cannot act on or could not read is not
/// enforced: pid 0 (the idle process, "[System Process]") and pid 4 (the kernel, "System") on
/// Windows, a process with no image path, and a process whose session lookup failed
/// ([`SESSION_UNKNOWN`]). The kill call refuses pid 0 and 4, and a process whose path or
/// session Windows does not give cannot be opened for a kill either, so blocking one only
/// filled "Recently blocked" with closes that never happened.
pub fn is_enforceable(p: &ProcessInfo, os: Os) -> bool {
    if p.path.is_empty() || p.session == SESSION_UNKNOWN {
        return false;
    }
    !(os == Os::Windows && (p.pid == 0 || p.pid == 4))
}

/// R45 addendum (21 Nov 2026), allow lists only: on Windows, a process with no visible window
/// whose image lives in a protected folder is a background part of Windows or of an installed
/// program (SECOCL64.exe, DefenderSessionHelper.exe, msedgewebview2.exe), not an app the user
/// opened, so an allow list does not close it. Protected folders: the Windows folder (minus
/// the subfolders a normal user can write, such as `Temp` and `Tasks`), Program Files,
/// Program Files (x86), ProgramData\Microsoft\Windows Defender, and WindowsApps (inside
/// Program Files), all on the drive of the Windows folder. A process with a window, any
/// process elsewhere (AppData, Downloads, Desktop, another drive), a script host, and the
/// admin, kill and settings tools stay enforced. On Linux there is no window data, so the
/// rule never applies there. The policy still blocks such a process when it belongs to a
/// blocked app (R30): see `policy::decide_all`.
pub fn is_windowless_background(
    p: &ProcessInfo,
    os: Os,
    windows_dir: &str,
    host_hashes: &[String],
) -> bool {
    if os != Os::Windows || p.has_window {
        return false;
    }
    if is_script_host(p, os, host_hashes)
        || is_task_manager(p, os)
        || is_settings_app(p, os)
        || WINDOWS_ADMIN_TOOLS
            .iter()
            .any(|t| match_name(p).eq_ignore_ascii_case(t))
    {
        return false;
    }
    in_protected_folder_windows(&p.path, windows_dir)
}

/// R1 addendum (21 Nov 2026, owner's request): under an allow list, Windows' own essential
/// tools stay open without being on the list: Command Prompt, PowerShell, Windows Terminal,
/// Windows Security, Snipping Tool, the Memory Diagnostic, Windows Backup and the Windows
/// sign-in prompt (`CredentialUIBroker.exe`, owner's choice, 9 Dec 2026). Each
/// counts only in the folder Windows installs it to (the Windows folder, Windows' own store
/// packages, or Program Files\PowerShell), which a normal user cannot write, so a renamed
/// program elsewhere does not pass. A block list still closes them (step 5), and Task Manager
/// and Settings still follow their switches (step 3). Windows only.
pub fn is_essential_tool(p: &ProcessInfo, os: Os, windows_dir: &str) -> bool {
    if os != Os::Windows {
        return false;
    }
    let path = p.path.to_lowercase().replace('/', "\\");
    let roots = win_roots(windows_dir);
    if roots.drive.is_empty() || path.split('\\').any(|part| part == "." || part == "..") {
        return false;
    }
    let name = file_name_of(&path);
    if let Some(in_windows) = path
        .strip_prefix(roots.windows.as_str())
        .and_then(|r| r.strip_prefix('\\'))
    {
        if WINDOWS_ESSENTIAL_IN_WINDOWS.contains(&in_windows) {
            return true;
        }
        return under_dir(in_windows, "systemapps", '\\')
            && WINDOWS_ESSENTIAL_SYSTEMAPP.contains(&name);
    }
    let Some(rest) = path
        .strip_prefix(roots.drive.as_str())
        .and_then(|r| r.strip_prefix('\\'))
    else {
        return false;
    };
    if let Some(pwsh) = rest.strip_prefix("program files\\powershell\\") {
        // Program Files\PowerShell\<version>\pwsh.exe
        return pwsh.split('\\').count() == 2 && name == "pwsh.exe";
    }
    let Some(in_apps) = rest.strip_prefix("program files\\windowsapps\\") else {
        return false;
    };
    let package = in_apps.split('\\').next().unwrap_or("");
    WINDOWS_ESSENTIAL_PACKAGES
        .iter()
        .any(|(prefix, names)| package.starts_with(prefix) && names.contains(&name))
}

/// R1 addendum (22 Nov 2026, owner's choice): under an allow list, OneDrive's
/// FileCoAuth.exe stays open. It is the windowless helper that lets Office save and
/// co-edit OneDrive files. OneDrive installs it per user under
/// `Users\<user>\AppData\Local\Microsoft\OneDrive\<version>\`, a folder the user can
/// write, so the path alone proves nothing. All of these must hold: the file is
/// `FileCoAuth.exe` in `<version>\` right below that OneDrive folder (or below
/// `Program Files\Microsoft OneDrive\` or `Program Files (x86)\Microsoft OneDrive\`), its
/// version resource names it `FileCoAuth.exe`, the platform found a valid Microsoft
/// signature on it ([`ProcessInfo::microsoft_signed`]), and it has no window. A renamed
/// program fails the signature or the name; a renamed Microsoft program fails the name.
/// Windows only.
pub fn is_onedrive_coauth(p: &ProcessInfo, os: Os, windows_dir: &str) -> bool {
    const FILE: &str = "filecoauth.exe";
    if os != Os::Windows || p.has_window || !p.microsoft_signed {
        return false;
    }
    let pe_ok = p
        .original_filename
        .as_deref()
        .is_some_and(|n| n.eq_ignore_ascii_case(FILE));
    if !pe_ok || !match_name(p).eq_ignore_ascii_case(FILE) {
        return false;
    }
    let path = p.path.to_lowercase().replace('/', "\\");
    let roots = win_roots(windows_dir);
    let Some(rest) = path
        .strip_prefix(roots.drive.as_str())
        .and_then(|r| r.strip_prefix('\\'))
    else {
        return false;
    };
    let parts: Vec<&str> = rest.split('\\').collect();
    if roots.drive.is_empty()
        || parts
            .iter()
            .any(|x| x.is_empty() || *x == "." || *x == "..")
    {
        return false;
    }
    match parts.as_slice() {
        ["users", _, "appdata", "local", "microsoft", "onedrive", _, file] => *file == FILE,
        ["program files" | "program files (x86)", "microsoft onedrive", _, file] => *file == FILE,
        _ => false,
    }
}

/// True when `path` lies in a Windows protected folder (see [`is_windowless_background`]).
/// A path with an empty, `.` or `..` part never counts, so a crafted path cannot climb out.
pub fn in_protected_folder_windows(path: &str, windows_dir: &str) -> bool {
    let path = path.to_lowercase().replace('/', "\\");
    let roots = win_roots(windows_dir);
    if roots.drive.is_empty() {
        return false;
    }
    let Some(rest) = path
        .strip_prefix(roots.drive.as_str())
        .and_then(|r| r.strip_prefix('\\'))
    else {
        return false;
    };
    if rest
        .split('\\')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return false;
    }
    if let Some(in_windows) = path
        .strip_prefix(roots.windows.as_str())
        .and_then(|r| r.strip_prefix('\\'))
    {
        return !WINDOWS_USER_WRITABLE
            .iter()
            .any(|d| under_dir(in_windows, d, '\\'));
    }
    PROTECTED_ON_SYSTEM_DRIVE
        .iter()
        .any(|d| under_dir(rest, d, '\\'))
}

/// Task Manager and kill tools that `block_task_manager` covers (R10).
pub fn is_task_manager(p: &ProcessInfo, os: Os) -> bool {
    let names = match os {
        Os::Windows => WINDOWS_TASK_MANAGER,
        Os::Linux => LINUX_TASK_MANAGER,
    };
    let name = match_name(p);
    match os {
        Os::Windows => names.iter().any(|f| name.eq_ignore_ascii_case(f)),
        Os::Linux => names.contains(&name),
    }
}

/// The system settings app that `block_settings` covers (R11).
pub fn is_settings_app(p: &ProcessInfo, os: Os) -> bool {
    let names = match os {
        Os::Windows => WINDOWS_SETTINGS,
        Os::Linux => LINUX_SETTINGS,
    };
    let name = match_name(p);
    match os {
        Os::Windows => names.iter().any(|f| name.eq_ignore_ascii_case(f)),
        Os::Linux => names.contains(&name),
    }
}

/// Lower-case paths relative to the Windows folder, exempt wherever they run.
const WINDOWS_EXACT: &[&str] = &["explorer.exe"];

/// Folders on the system drive (relative, lower case) whose files a normal user cannot write.
const PROTECTED_ON_SYSTEM_DRIVE: &[&str] = &[
    "program files",
    "program files (x86)",
    "programdata\\microsoft\\windows defender",
];

/// Subfolders of the Windows folder (relative, lower case) that a normal user can create
/// files in on a stock install; a file there is never "protected".
const WINDOWS_USER_WRITABLE: &[&str] = &[
    "temp",
    "tasks",
    "tracing",
    "debug",
    "pla",
    "registration\\crmlog",
    "system32\\tasks",
    "system32\\tasks_migrated",
    "system32\\spool",
    "system32\\microsoft\\crypto",
    "system32\\com\\dmp",
    "system32\\fxstmp",
    "system32\\logfiles",
    "syswow64\\tasks",
    "syswow64\\com\\dmp",
    "syswow64\\fxstmp",
];

/// Admin tools that stay enforced under an allow list even without a window (DECISIONS.md,
/// 19 Nov 2026: admin and kill tools are not exempt). Script hosts, the R10 kill tools and the
/// R11 settings apps are checked by their own matchers.
const WINDOWS_ADMIN_TOOLS: &[&str] = &[
    "sc.exe",
    "reg.exe",
    "net.exe",
    "net1.exe",
    "netsh.exe",
    "schtasks.exe",
    "at.exe",
    "bcdedit.exe",
    "icacls.exe",
    "takeown.exe",
    "runas.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "msiexec.exe",
    "powershell_ise.exe",
    "w32tm.exe",
    "tzutil.exe",
    "shutdown.exe",
    "bash.exe",
    "wsl.exe",
];

/// Essential tools by lower-case path relative to the Windows folder ([`is_essential_tool`]).
const WINDOWS_ESSENTIAL_IN_WINDOWS: &[&str] = &[
    "system32\\cmd.exe",
    "syswow64\\cmd.exe",
    "system32\\windowspowershell\\v1.0\\powershell.exe",
    "syswow64\\windowspowershell\\v1.0\\powershell.exe",
    "system32\\windowspowershell\\v1.0\\powershell_ise.exe",
    "syswow64\\windowspowershell\\v1.0\\powershell_ise.exe",
    "system32\\openconsole.exe",
    "system32\\mdsched.exe",
    "system32\\sdclt.exe",
    // The password, PIN and Windows Hello prompt that apps open (owner, 9 Dec 2026).
    "system32\\credentialuibroker.exe",
];

/// Essential tools under `<Windows>\SystemApps\` by file name ([`is_essential_tool`]).
const WINDOWS_ESSENTIAL_SYSTEMAPP: &[&str] = &["windowsbackupclient.exe", "sechealthui.exe"];

/// Windows' own store packages (name prefix in `WindowsApps`, lower case) and the essential
/// programs in each ([`is_essential_tool`]).
const WINDOWS_ESSENTIAL_PACKAGES: &[(&str, &[&str])] = &[
    ("microsoft.sechealthui_", &["sechealthui.exe"]),
    (
        "microsoft.windowsterminal_",
        &["windowsterminal.exe", "openconsole.exe"],
    ),
    (
        "microsoft.windowsterminalpreview_",
        &["windowsterminal.exe", "openconsole.exe"],
    ),
    (
        "microsoft.screensketch_",
        &["snippingtool.exe", "screenclippinghost.exe"],
    ),
    ("microsoft.powershell_", &["pwsh.exe"]),
    ("microsoftwindows.client.cbs_", &["windowsbackupclient.exe"]),
];

/// Lower-case names relative to `<Windows>\system32\`; one entry (`wbem\`) is a subfolder.
const WINDOWS_SYSTEM32: &[&str] = &[
    "dwm.exe",
    "csrss.exe",
    "winlogon.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "smss.exe",
    "svchost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "fontdrvhost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "dllhost.exe",
    "conhost.exe",
    "audiodg.exe",
    "userinit.exe",
    "logonui.exe",
    "consent.exe",
    "smartscreen.exe",
    "securityhealthsystray.exe",
    "applicationframehost.exe",
    "backgroundtaskhost.exe",
    "wudfhost.exe",
    "dashost.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    // Windows 11 24H2 Quick Settings and the notification flyouts (21 Nov 2026).
    "shellhost.exe",
    "wbem\\wmiprvse.exe",
];

/// Under `<Windows>\SystemApps\` (they sit in per-package folders), exempt by file name.
const WINDOWS_SYSTEMAPP: &[&str] = &[
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    // Windows 10 search (Microsoft.Windows.Search_cw5n1h2txyewy), 21 Nov 2026.
    "searchapp.exe",
    "textinputhost.exe",
    "lockapp.exe",
];

/// Linux folders whose whole contents the desktop needs.
const LINUX_DIRS: &[&str] = &[
    "/usr/libexec/",
    "/usr/lib/systemd/",
    "/usr/lib/xorg/",
    "/usr/lib/at-spi2-core/",
];

const LINUX_USR_BIN: &[&str] = &[
    "gnome-shell",
    "Xwayland",
    "Xorg",
    "pipewire",
    "pipewire-pulse",
    "wireplumber",
    "dbus-daemon",
    "dbus-broker",
    "dbus-broker-launch",
    "plasmashell",
    "kwin_wayland",
    "kwin_x11",
    "ksmserver",
    "xfwm4",
    "xfce4-panel",
    "xfce4-session",
    "ibus-daemon",
    "pulseaudio",
    "gnome-keyring-daemon",
    "ssh-agent",
];

const WINDOWS_TASK_MANAGER: &[&str] = &[
    "taskmgr.exe",
    "resmon.exe",
    "perfmon.exe",
    "taskkill.exe",
    "tskill.exe",
    "wmic.exe",
    "procexp.exe",
    "procexp64.exe",
    "procexp64a.exe",
    "processhacker.exe",
    "systeminformer.exe",
];

const LINUX_TASK_MANAGER: &[&str] = &[
    "kill",
    "pkill",
    "killall",
    "xkill",
    "top",
    "htop",
    "btop",
    "gnome-system-monitor",
    "ksysguard",
    "plasma-systemmonitor",
];

const WINDOWS_SETTINGS: &[&str] = &[
    "systemsettings.exe",
    "control.exe",
    "mmc.exe",
    "regedit.exe",
    "regedt32.exe",
    "msconfig.exe",
];

const LINUX_SETTINGS: &[&str] = &[
    "gnome-control-center",
    "systemsettings",
    "xfce4-settings-manager",
    "cinnamon-settings",
    "unity-control-center",
];

/// True when `path` is one or more levels below `dir` (never `dir` itself or a look-alike sibling).
fn under_dir(path: &str, dir: &str, sep: char) -> bool {
    let dir = dir.trim_end_matches(sep);
    if dir.is_empty() || !path.starts_with(dir) || path.len() <= dir.len() {
        return false;
    }
    path.as_bytes()[dir.len()] == sep as u8
}

/// The part of `path` after the last `\` or `/`.
fn file_name_of(path: &str) -> &str {
    match path.rfind(['\\', '/']) {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// The file name to compare: `name` when the platform set it, else the file name of `path`.
fn match_name(p: &ProcessInfo) -> &str {
    if p.name.is_empty() {
        file_name_of(&p.path)
    } else {
        &p.name
    }
}
