//! System processes that are never blocked (R45). Admin and kill tools are NOT here.

use crate::model::{Os, ProcessInfo};

/// `install_dir` is Lockdown's own install folder; its files are exempt.
pub fn is_system_exempt(p: &ProcessInfo, os: Os, install_dir: &str) -> bool {
    if p.session == 0 {
        return true;
    }
    match os {
        Os::Windows => {
            let path = p.path.to_lowercase().replace('/', "\\");
            let dir = install_dir.to_lowercase().replace('/', "\\");
            if under_dir(&path, &dir, '\\') {
                return true;
            }
            if WINDOWS_EXACT.contains(&path.as_str()) {
                return true;
            }
            if let Some(rest) = path.strip_prefix(WINDOWS_SYSTEM32_ROOT) {
                if WINDOWS_SYSTEM32.contains(&rest) {
                    return true;
                }
            }
            if under_dir(&path, WINDOWS_SYSTEMAPP_ROOT, '\\')
                && WINDOWS_SYSTEMAPP.contains(&file_name_of(&path))
            {
                return true;
            }
            false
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

const WINDOWS_SYSTEM32_ROOT: &str = "c:\\windows\\system32\\";
const WINDOWS_SYSTEMAPP_ROOT: &str = "c:\\windows\\systemapps";

/// Exact lower-case `\` paths exempt wherever they run.
const WINDOWS_EXACT: &[&str] = &["c:\\windows\\explorer.exe"];

/// Lower-case names relative to `c:\windows\system32\`; one entry (`wbem\`) is a subfolder.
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
    "wbem\\wmiprvse.exe",
];

/// Under `c:\windows\systemapps\` (they sit in per-package folders), exempt by file name.
const WINDOWS_SYSTEMAPP: &[&str] = &[
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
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
    match path.rfind(|c: char| c == '\\' || c == '/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// The file name to compare: `name` when the platform set it, else the file name of `path`.
fn match_name<'a>(p: &'a ProcessInfo) -> &'a str {
    if p.name.is_empty() {
        file_name_of(&p.path)
    } else {
        &p.name
    }
}
