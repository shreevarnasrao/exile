# Micromanager behavior

Research only. No Cold Turkey code is copied here. Claims cite a file path, a registry key, a method name, or a REA evidence id. Confidence is high, medium, or low.

Observed on `shreevarna` (SSH host `winpc`) on 17 Nov 2026. The Micromanager process was not running. `locked` was `false`.

## What it is

Cold Turkey Micromanager 1.3 is a .NET Framework 4.8 Windows Forms program. It is not Electron. The window hosts a WebBrowser control (`SHDocVw`) and loads `web\index.html`. High.

| Fact | Evidence |
| --- | --- |
| Product version 1.3.0.0 | File version on `C:\Program Files\Cold Turkey Micromanager\Cold Turkey Micromanager.exe`. Assembly name `Cold Turkey Micromanager`, version `1.3.0.0`. |
| .NET Framework 4.8, CIL, AnyCPU | REA `inspect_managed_artifact`, evidence `ev_e876fcc486ea881e1db2aade3642bdc534a714460d1ee6c4c7d115d823c66a8d`. SHA-256 `03c58cd73b57a7b41debc81a33faff0c1767f09705f061f9976bce5fe78abc5d`. MVID `d3e2309d-f6a5-4619-a8ba-0a2c99054b5c`. |
| UI shell | Type `Cold_Turkey_Micromanager.Micromanager`. References `System.Windows.Forms` and `SHDocVw.WebBrowser`. Web files under `web\`. REA JavaScript summary evidence `ev_82db66814bc572cd7ed928364528c7f1873c8105d9947f20c2fad3202dcba7dc`: 1 script parsed (`web\js\index.js`), 0 Electron windows. |
| Helper | `CTMHelper.exe`, assembly `Cold_Turkey_Micromanager_Helper`, one type `Class1`. SHA-256 `9beb4e6ff2534366961eeb49b2e40a0fdc67ae19cd9f74745aea8a33b54a33ab`. Evidence `ev_212bdcea8a95fc8d81ad4a510dd1afe3a17bcd8f865c17879cd6a5cf627e039d`. |
| Installer | `unins000.exe` in the install folder. Uninstall entry `Cold Turkey Micromanager`, version 1.3, location `C:\Program Files\Cold Turkey Micromanager\`. |
| Update check | String `https://getcoldturkey.com/micromanager/version/windows/` loaded by the assembly. Method `Checkupdate`. High that a version check exists. The network call was not run. |

Cold Turkey Blocker 4.9 is a separate install at `C:\Program Files\Cold Turkey\`. Its service `Power_a17007` (`ServiceHub.Power.exe`) runs as `LocalSystem`. Micromanager's member list does not call that service. Do not treat Blocker's service, drivers, or SQLite files as Micromanager behavior. High for the separation. Low that some shared files exist and were not fully traced.

No Micromanager driver was found. `Win32_SystemDriver` had no Cold Turkey path.

## How it decides which apps to block

Enforcement starts from visible windows, then the process behind the window. High.

- `OpenWindowGetter.GetOpenWindows` calls `EnumWindows`, `GetWindowTextLength`, `IsWindowVisible`, `IsIconic`, and `GetShellWindow` (`user32`).
- `BlockWindows` reads the foreground window (`GetForegroundWindow`, `GetWindowProcessId`), then walks those windows.
- It compares `ProcessName` after `ToLower` with `List.Contains`.
- `GetRealProcess` calls `EnumChildWindows`. The string `ApplicationFrameHost` is in the same assembly. Medium: this is how a UWP window is mapped to the real process. The branch was not executed.
- A regex is applied (`Regex.IsMatch`). The string `.*cold.*turkey.*writer.*` is in the assembly. Medium: that pattern is the writer exception. The call site was not paired to that exact string.
- Extra process names present as loaded strings: `taskmgr`, `control`, `systemsettings`, `mmc`, `regedit`, and `windowsinternal.composableshell.experiences.textinput.inputapp`. High that those names exist. Medium that they are the Task Manager and Settings block list.

An app is identified by process name, not by a signature check. No Authenticode call appears in `BlockWindows`. Import of an exe exists (`ImportExeFile`). Whether the saved allowlist stores a path or only a name is open.

`BlockWindows` calls both `Process.Kill` and `ShowWindow`. `MinimizeAllOtherWindows` calls `ShowWindow` and does not call `Kill`. High: minimize and close are both implemented. Which registry flag selects `Kill` was not paired to a string. The settings UI names that choice; the value names `blockTaskManager` and `blockSettings` are separate.

Windowless processes are not in an `EnumWindows` list that keeps only visible windows. Medium: a process with no window is missed. Not tested live.

## Timer, restart, and breaks

Settings live in `HKLM\SOFTWARE\Cold Turkey\Micromanager\Settings`. Read on 17 Nov 2026 while unlocked:

| Name | Value observed |
| --- | --- |
| durationType | timer |
| durationStep | custom |
| startTime | 0 |
| endTime | 0 |
| breakType | none |
| workVal | 0 |
| breakVal | 0 |
| locked | false |
| show24 | true |
| blockTaskManager | false |
| blockSettings | false |

`whitelist` and `allowanceVal` exist. Their contents are not copied here.

`CalculateCurrentState` uses `DateTime.Now` and `TimeSpan`. It calls `MinimizeAllOtherWindows`, `AlertBreak`, `AlertWork`, and `End`. High: the PC clock is the clock. No NTP call appears in that method.

Loaded strings include `restart`, `timer`, `pomodoro`, `allowance`, `work left`, and `break left`. `Start` parses six integers into two `DateTime` values and writes the registry, then starts two `System.Timers.Timer` instances. High: a running block uses in-process timers plus the saved start and end. Sleep, hibernate, and clock changes were not tested.

`End` stops both timers, writes the registry through `GetLMRegistryKey`, calls `RemoveScheduledTask`, and may call `AlertEnd`. High.

## Self-protection

Micromanager does not install its own Windows service. While `locked` was `false`, scheduled task `Power_a17008` was absent. High.

`Start` calls `AddScheduledTask`. That method builds a task with the Task Scheduler library:

- description string `Power Management`
- group `S-1-5-32-544` (Administrators)
- run level set on the principal
- hidden
- `DisallowStartIfOnBatteries` and `StopIfGoingOnBatteries` set
- a daily trigger and a logon trigger
- an exec action whose path is `BaseDirectory` plus the string `CTMHelper.exe`
- the task name string is `Power_a17008`

`End` and `CTMHelper` both call `RemoveScheduledTask` (`TaskFolder.DeleteTask`). High: the task is the reboot hook, and it is removed when the block ends. The task was not seen running, because no block was active.

`CTMHelper` strings include `Global\ColdTurkeyMicromanager`, `stopOnLogout`, and the same settings key. Methods: `Main`, `stopOnLogout`, `RemoveScheduledTask`, `GetLMRegistryKey`. Medium: the helper holds a mutex and clears a block on logout. Not executed.

`FormClosing` exists. Whether it cancels close while `locked` is true was not read from a branch. Open.

No file ACL or service watchdog for Micromanager itself was observed.

## Storage

| Store | Role | Confidence |
| --- | --- | --- |
| `HKLM\SOFTWARE\Cold Turkey\Micromanager\Settings` | Block state. `GetLMRegistryKey` and `SetValue` from `Start`, `End`, and the option updates. | High |
| `HKCU\SOFTWARE\Cold Turkey\Micromanager\Settings` | `GetCURegistryKey` exists. The key was absent on this PC. | High that the method exists. Low that HKCU is used on this machine. |
| Allowlist files `*.ctmal` and `*.ctmwl` | Import and export dialogs. Import checks the text with `^[0-9A-F:]+$`. `StringToHex` and `HexToString` exist. | High for the file types. Medium that the file body is hex text. |
| `C:\ProgramData\Cold Turkey\*.db` | Present, and owned by Blocker's install (SQLite DLLs are in the Blocker folder, not in the Micromanager folder). | Medium that Micromanager does not use these files. |

No encryption API appears in the Micromanager methods that write settings. Values read back as plain strings. High for the values that were read.

## Known limits of this product

These are design facts, not steps.

- The enforcer is a user-session process. There is no Micromanager SYSTEM service.
- The saved task `Power_a17008` exists only while a block is started, and the helper removes tasks.
- Time comes from `DateTime.Now`.
- Matching uses the process name and a window list.

## Open questions

1. Which flag in `BlockWindows` chooses `Process.Kill` versus `ShowWindow`, and which `ShowWindow` command is used.
2. Whether the allowlist stores a path, a process name, or both.
3. Whether `FormClosing` refuses to exit while `locked` is true.
4. What `CTMHelper` does on logout, besides the method name `stopOnLogout`.
5. What happens to `endTime` across sleep, reboot, and a changed PC clock. Not tested, because no live lock was started.
6. Whether any Micromanager path writes Blocker's `data-*.db` files.
