# Linux port

Micromanager has no Linux version. This page maps what we learned on Windows (`docs/micromanager-behavior.md`) and what Lockdown does on Windows to Linux. The rules (lists, schedules, the lock, trusted time) are the same code: `lockdown-core` (R39).

| Part | Micromanager on Windows | Lockdown on Windows | Lockdown on Linux |
| --- | --- | --- | --- |
| Enforcer | User-session WinForms process | `lockdownd` service as SYSTEM (R33) | `lockdownd` systemd service as root (R39) |
| Restart after a kill | Scheduled task `Power_a17008` while a block runs | Service recovery actions plus a SYSTEM scheduled task that starts the service (R36) | `Restart=always`, `RestartSec=1`; the unit is not stoppable by a normal user |
| Process list | `EnumWindows`, then the window's process | Toolhelp32 snapshot of every process, plus window owners | `/proc/<pid>/exe`, `status`, `cmdline` |
| App identity | Process name, lower case | Path, PE `OriginalFilename` and `ProductName`, SHA-256 (R43) | Path, SHA-256, and whether the user can write the file (R43) |
| Window-less apps | Missed (only visible windows) | Enforced (R30) | Enforced (R30) |
| Minimize | `ShowWindow` | `ShowWindow(SW_MINIMIZE)` on each top window | Not available to a root service in v1; Lockdown closes the app instead (R12 allows close when there is no window) |
| Close | `Process.Kill` | `TerminateProcess` | `SIGKILL` |
| Task Manager block | Process names `taskmgr` and others | `taskmgr.exe`, `resmon.exe`, `perfmon.exe`, `taskkill.exe`, `wmic.exe`, Process Explorer, System Informer (R10) | `kill`, `pkill`, `killall`, `xkill`, `top`, `htop`, `btop`, GNOME and KDE system monitors (R10) |
| Settings block | `systemsettings`, `control`, `mmc`, `regedit` | The same, plus `msconfig.exe` (R11) | `gnome-control-center`, `systemsettings`, `xfce4-settings-manager`, `cinnamon-settings`, `unity-control-center` (R11) |
| System processes kept | Not documented | Fixed exact paths and session 0 (R45) | Fixed exact paths, `/usr/libexec/` and a few system folders, and every process of a uid below 1000 (R45) |
| Clock | `DateTime.Now` (PC clock) | NTP plus HTTPS `Date`, anchored to `GetTickCount64` (R23, R24) | NTP plus HTTPS `Date`, anchored to `CLOCK_BOOTTIME` (R23, R24) |
| Restart detection | Not known | Registry `PrefetchParameters\BootId` (R8) | `/proc/sys/kernel/random/boot_id` (R8) |
| State | Plain values in `HKLM\SOFTWARE\Cold Turkey\Micromanager\Settings` | Signed file in `%ProgramData%\Lockdown\`, ACL: SYSTEM and Administrators write, Users read (R35) | Signed file in `/var/lib/lockdown/`, mode `0600` root (R35) |
| State key | None | `%ProgramData%\Lockdown\key`, SYSTEM only | `/var/lib/lockdown/key`, root only |
| UI to enforcer | In-process | Named pipe `\\.\pipe\lockdown`; the service checks the caller's session and a per-boot token (R34) | Unix socket `/run/lockdown/lockdown.sock`; the service checks `SO_PEERCRED` and the token (R34) |
| UI | WebBrowser control | Slint window, no browser engine | The same Slint window |
| Uninstall while locked | Not protected | The installer asks the service; the service refuses while locked (R22) | The package's `prerm` asks the service and fails while locked (R22) |
| Packages | Inno Setup installer | `Lockdown-Setup.exe` and a portable zip (R49) | `.deb` and AppImage (R49) |

## Known Linux limits

- A user with `sudo` can stop a root service, edit `/var/lib/lockdown`, or boot another kernel. Lockdown cannot stop root. The red team records these as known limits, like booting another OS on Windows.
- Wayland gives a root process no way to minimize another user's window. Lockdown closes the app instead.
- A process inside a container or a VM is outside `/proc` of the host's user view only when it runs under another PID namespace. Flatpak and Snap apps are still host processes; they are matched by their real exe path under `/var/lib/flatpak/` or `/snap/`.
