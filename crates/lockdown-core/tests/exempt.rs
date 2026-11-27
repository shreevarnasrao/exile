//! Acceptance tests for the system exempt set (R45) and the Task Manager (R10) and
//! settings (R11) matchers, on both operating systems.

use lockdown_core::exempt::{is_settings_app, is_system_exempt, is_task_manager};
use lockdown_core::model::{Os, ProcessInfo};

fn make(path: &str, name: &str, session: u32) -> ProcessInfo {
    ProcessInfo {
        pid: 4321,
        ppid: 100,
        path: path.to_string(),
        name: name.to_string(),
        original_filename: None,
        product_name: None,
        sha256: None,
        session,
        has_window: true,
        file_user_writable: false,
        microsoft_signed: false,
        cmdline: Vec::new(),
        arg_files: Vec::new(),
        arg_overflow: false,
        signer: None,
    }
}

const WIN_INSTALL: &str = "C:\\Program Files\\Lockdown";
const LINUX_INSTALL: &str = "/opt/lockdown";

#[test]
fn r45_system_exempt() {
    // Windows: the shell is exempt where it lives; a copy elsewhere is not.
    assert!(is_system_exempt(
        &make("c:\\Windows\\explorer.exe", "explorer.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("C:\\Users\\a\\explorer.exe", "explorer.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    // Admin tools are not exempt, even from System32.
    assert!(!is_system_exempt(
        &make("C:\\Windows\\System32\\cmd.exe", "cmd.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make(
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("C:\\Windows\\System32\\regedit.exe", "regedit.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("C:\\Windows\\System32\\taskmgr.exe", "taskmgr.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    // The System32 set: exact names only, case does not matter, wbem is a subfolder.
    assert!(is_system_exempt(
        &make("C:\\Windows\\System32\\dwm.exe", "dwm.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(is_system_exempt(
        &make(
            "C:\\WINDOWS\\system32\\RUNTIMEBROKER.EXE",
            "runtimebroker.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(is_system_exempt(
        &make(
            "c:\\WINDOWS\\system32\\wbem\\WMIPRVSE.EXE",
            "WmiPrvSE.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("C:\\Windows\\System32\\dwm-hook.exe", "dwm-hook.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("C:\\Windows\\System32x\\dwm.exe", "dwm.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    // SystemApps: exempt by file name inside per-package folders.
    assert!(is_system_exempt(
        &make(
            "C:\\Windows\\SystemApps\\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\\StartMenuExperienceHost.exe",
            "StartMenuExperienceHost.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(is_system_exempt(
        &make("C:\\Windows\\SystemApps\\lockapp.exe", "lockapp.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make(
            "C:\\Program Files\\WindowsApps\\startmenuexperiencehost.exe",
            "startmenuexperiencehost.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make(
            "C:\\Windows\\SystemApps\\evil_cw5n1h2txyewy\\malware.exe",
            "malware.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL
    ));
    // Session 0 is never enforced on Windows; the same app in a user session is.
    assert!(is_system_exempt(
        &make("C:\\Program Files\\Vendor\\app.exe", "app.exe", 0),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("C:\\Program Files\\Vendor\\app.exe", "app.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    // The install folder is exempt; a look-alike sibling folder is not.
    assert!(is_system_exempt(
        &make(
            "C:\\PROGRAM FILES\\Lockdown\\lockdown-service.exe",
            "lockdown-service.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make(
            "C:\\Program Files\\Lockdown helper\\lockdown-service.exe",
            "lockdown-service.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL
    ));

    // Linux: the desktop shell and audio are exempt by exact /usr/bin/ name.
    assert!(is_system_exempt(
        &make("/usr/bin/gnome-shell", "gnome-shell", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(is_system_exempt(
        &make("/usr/bin/Xwayland", "Xwayland", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(is_system_exempt(
        &make("/usr/bin/plasmashell", "plasmashell", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    // The four Linux folders are exempt whole.
    assert!(is_system_exempt(
        &make("/usr/libexec/gsd-power", "gsd-power", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(is_system_exempt(
        &make("/usr/lib/systemd/systemd-logind", "systemd-logind", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(is_system_exempt(
        &make("/usr/lib/xorg/Xorg", "Xorg", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(is_system_exempt(
        &make(
            "/usr/lib/at-spi2-core/at-spi-bus-launcher",
            "at-spi-bus-launcher",
            1
        ),
        Os::Linux,
        LINUX_INSTALL
    ));
    // Session 0 (root daemons) is never enforced; a copy in the home folder is not exempt.
    assert!(is_system_exempt(
        &make("/usr/sbin/sshd", "sshd", 0),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("/usr/bin/bash", "bash", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("/home/u/gnome-shell", "gnome-shell", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("/usr/lib/gsd-power", "gsd-power", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("/usr/libexecx/gsd-power", "gsd-power", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(!is_system_exempt(
        &make("/usr/bin/GNOME-Shell", "gnome-shell", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(!is_system_exempt(
        &make(
            "/opt/lockdown-helper/lockdown-service",
            "lockdown-service",
            1
        ),
        Os::Linux,
        LINUX_INSTALL
    ));
    assert!(is_system_exempt(
        &make("/opt/lockdown/lockdown-service", "lockdown-service", 1),
        Os::Linux,
        LINUX_INSTALL
    ));
}

#[test]
fn r10_block_task_manager() {
    // Windows: every kill tool, in every case spelling; near misses stay out.
    for name in [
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
    ] {
        let path = format!("C:\\Windows\\System32\\{name}");
        assert!(
            is_task_manager(&make(&path, name, 1), Os::Windows),
            "{name}"
        );
    }
    for name in ["TaskMgr.EXE", "SystemInformer.exe", "ProcessHacker.EXE"] {
        assert!(
            is_task_manager(&make(&format!("C:\\tools\\{name}"), name, 1), Os::Windows),
            "{name}"
        );
    }
    for name in [
        "notepad.exe",
        "cmd.exe",
        "taskmgr64.exe",
        "procexp",
        "resmon2.exe",
    ] {
        assert!(
            !is_task_manager(
                &make(&format!("C:\\Windows\\System32\\{name}"), name, 1),
                Os::Windows
            ),
            "{name}"
        );
    }
    // The platform layer may leave `name` empty; the file name of `path` still matches.
    assert!(is_task_manager(
        &make("C:\\Windows\\SysWOW64\\perfmon.exe", "", 1),
        Os::Windows
    ));

    // Linux: every kill tool; a near miss, a case change and a plain shell stay out.
    for name in [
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
    ] {
        assert!(
            is_task_manager(&make(&format!("/usr/bin/{name}"), name, 1), Os::Linux),
            "{name}"
        );
    }
    assert!(is_task_manager(&make("/bin/busybox", "htop", 1), Os::Linux));
    for name in [
        "killall5",
        "mkill",
        "bottom",
        "Top",
        "gnome-system-monitor-fake",
    ] {
        assert!(
            !is_task_manager(&make(&format!("/usr/bin/{name}"), name, 1), Os::Linux),
            "{name}"
        );
    }
}

#[test]
fn r11_block_settings() {
    // Windows: the settings app, Control Panel, the Snap-in console and the registry editors.
    for name in [
        "systemsettings.exe",
        "control.exe",
        "mmc.exe",
        "regedit.exe",
        "regedt32.exe",
        "msconfig.exe",
    ] {
        let path = format!("C:\\Windows\\System32\\{name}");
        assert!(
            is_settings_app(&make(&path, name, 1), Os::Windows),
            "{name}"
        );
    }
    assert!(is_settings_app(
        &make("C:\\Windows\\regedit.exe", "RegEdit.EXE", 1),
        Os::Windows
    ));
    for name in [
        "notepad.exe",
        "controls.exe",
        "mmc64.exe",
        "regedi.exe",
        "control",
    ] {
        assert!(
            !is_settings_app(
                &make(&format!("C:\\Windows\\System32\\{name}"), name, 1),
                Os::Windows
            ),
            "{name}"
        );
    }

    // Linux: the desktop settings centers; near misses and case changes stay out.
    for name in [
        "gnome-control-center",
        "systemsettings",
        "xfce4-settings-manager",
        "cinnamon-settings",
        "unity-control-center",
    ] {
        assert!(
            is_settings_app(&make(&format!("/usr/bin/{name}"), name, 1), Os::Linux),
            "{name}"
        );
    }
    for name in [
        "xfsettingsd",
        "systemsetting",
        "cinnamon-settings-daemon",
        "unity-control-centre",
        "gnome-tweaks",
    ] {
        assert!(
            !is_settings_app(&make(&format!("/usr/bin/{name}"), name, 1), Os::Linux),
            "{name}"
        );
    }
    // The lists do not overlap: a Task Manager is not a settings app.
    assert!(!is_settings_app(
        &make("C:\\Windows\\System32\\taskmgr.exe", "taskmgr.exe", 1),
        Os::Windows
    ));
    assert!(!is_task_manager(
        &make("C:\\Windows\\System32\\regedit.exe", "regedit.exe", 1),
        Os::Windows
    ));
    assert!(!is_settings_app(
        &make("/usr/bin/gnome-system-monitor", "gnome-system-monitor", 1),
        Os::Linux
    ));
}

/// Fix 5 (21 Nov 2026, R52): ShellHost.exe (Windows 11 24H2 Quick Settings, in System32) and
/// SearchApp.exe (Windows 10 search, under SystemApps) are part of the shell; copies
/// elsewhere are not exempt.
#[test]
fn r45_shellhost_and_searchapp_are_exempt() {
    assert!(is_system_exempt(
        &make(r"C:\Windows\System32\ShellHost.exe", "ShellHost.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(is_system_exempt(
        &make(
            r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe",
            "SearchApp.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make(r"C:\Users\bob\Downloads\ShellHost.exe", "ShellHost.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
    assert!(!is_system_exempt(
        &make(r"C:\Users\bob\SearchApp.exe", "SearchApp.exe", 1),
        Os::Windows,
        WIN_INSTALL
    ));
}

/// Fix 4 (R52): the exempt set sits in the Windows folder the platform read.
#[test]
fn r45_exempt_set_follows_the_windows_folder() {
    use lockdown_core::exempt::is_system_exempt_in;
    let explorer_d = make(r"D:\Windows\explorer.exe", "explorer.exe", 1);
    let explorer_c = make(r"C:\Windows\explorer.exe", "explorer.exe", 1);
    assert!(is_system_exempt_in(
        &explorer_d,
        Os::Windows,
        WIN_INSTALL,
        r"D:\Windows"
    ));
    assert!(!is_system_exempt_in(
        &explorer_c,
        Os::Windows,
        WIN_INSTALL,
        r"D:\Windows"
    ));
    assert!(is_system_exempt_in(
        &make(
            r"D:\Windows\SystemApps\X_cw5n1h2txyewy\SearchApp.exe",
            "SearchApp.exe",
            1
        ),
        Os::Windows,
        WIN_INSTALL,
        r"D:\Windows"
    ));
}
