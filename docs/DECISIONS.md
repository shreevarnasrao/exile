# Decisions

## 17 Nov 2026: research stays out of the repo

Micromanager binaries and the web UI stay in `/tmp/mm-rea` on the server. The repo keeps behavior notes only. No decompiled source is committed.

Reason: the new program is written from our spec. Cold Turkey's files are evidence, not source.

## 17 Nov 2026: do not copy files onto shreevarna (replaced on 19 Nov 2026)

The owner said not to download or copy anything onto the Windows laptop `shreevarna`.

What we do: edit and build on the server. Do not `scp` to that PC. Do not run an installer there. Do not `git pull` there.

What changes if we ignore it: the laptop disk and the live account get Exile files before the owner asked.

Windows tests that need a real session wait for another machine, or for a later yes. R41 still forbids a long block on that account.

## 19 Nov 2026: the laptop is the Windows test machine (replaces the 17 Nov rule)

The owner said: use the laptop `shreevarna` on Tailscale for Windows builds, CI and tests. Use the provided Linux VMs for Linux. Do not use GitHub Actions. Do not use Omen.

What we do:

- Windows: `scripts/ci-windows.ps1` runs on `shreevarna` as `shree`, in `C:\exile-ci\`. SSH uses the server key `win_build`. That session has an elevated admin token, so no UAC click is needed.
- Linux: `scripts/ci-linux.sh` runs on the InstaBox VMs `instabox2` to `instabox7`. `instabox1` is Omen's standby VM, so it is the last choice.
- Omen only edits files and runs git. It does not build or test.

Lock tests on the laptop still follow R41. See the next decision.

## 19 Nov 2026: lock tests on the laptop are scoped to fixture folders

The laptop has one real user, `shree`. That is the owner's account. A block from a release build would block the owner's own apps.

What we do: a debug build has a test scope. When the scope is set, the service enforces only processes whose image path is under `C:\exile-test\fixtures\` (Linux: `/var/lib/exile-test/fixtures/`). Every test block lasts at most 5 minutes. The scope and the developer escape are compiled out of the release build (R40, R49). The CI script removes the test service and the fixture folder at the end, so the laptop goes back to a clean state.

Chrome tests copy the installed Chrome folder into the fixture folder, then rename or move it there. The owner's own Chrome is never touched.

What changes if we ignore it: a test could close the owner's apps for minutes, or lock the account.

A release build is not run on the laptop's real account. Release enforcement on Windows is tested in a test user or in Windows Sandbox later, when the owner says yes to enabling either one.

## 19 Nov 2026: a stricter edit to an active list is allowed

R20 says a user may add blocking. R22 says editing an active list fails. We read R22 as "a loosening edit fails". Removing an app from an active allowlist, or adding an app to an active blocklist, is allowed. The other direction fails.

Reason: the owner's feature 5 says "You can only make things stricter."

## 19 Nov 2026: a repeating schedule needs a last date

A repeat without a last date would lock the machine for ever, because a saved schedule cannot be deleted. So a repeat must have `repeat_until`. The UI suggests 4 weeks. One occurrence of a repeating schedule lasts at most 24 hours.

## 19 Nov 2026: helpers share an app only inside a private folder

R30 groups helper processes by install path. A shared folder (`C:\Windows`, `System32`, `SysWOW64`, `Program Files` itself, a drive root, `Downloads`, `Desktop`, `/usr/bin`, `/bin`, `/usr/local/bin`, `/opt` itself) does not group. In those folders only the exact exe matches.

Reason: allowing `notepad.exe` must not allow `cmd.exe` from the same folder. Rigidity wins over convenience.

## 19 Nov 2026: child processes are not allowed because of their parent

A process started by an allowed app is judged by its own path. It is not allowed only because its parent is allowed.

Reason: an allowed chat app that opens a link would otherwise start a browser that is not on the list. The cost: a coding list must list `git`, `node`, or a shell itself.

## 19 Nov 2026: a short list of system processes is never blocked

Allowlist mode blocks every other app, but it must not close the Windows shell or the Linux desktop. The exempt set is a fixed list of exact paths (for example `C:\Windows\explorer.exe`, `dwm.exe`, `csrss.exe`, `sihost.exe`, `ctfmon.exe`, and Exile's own files). Processes in session 0 are not enforced on Windows, because they cannot show a window to the user. Admin tools (`cmd`, `powershell`, `regedit`, `mmc`, `taskkill`, `sc`, `wmic`, `control`) are not exempt. The list is in `crates/exile-core/src/exempt.rs` and in `docs/linux-port.md`.

## 19 Nov 2026: block and break notices are shown by the UI

The service runs in session 0 on Windows and as root on Linux, so it cannot show a window on the user's desktop. The service only logs events and puts them in `Status`. The UI compares each new status with the last one and shows the notice (block started, break started, break ended, app closed). When the UI is not running, no notice is shown, but enforcement does not change.

## 19 Nov 2026: the Windows installer is built with NSIS on a Linux VM

The laptop has no installer tool, and nothing may be installed on it. NSIS (`makensis`) runs on Linux and makes a normal Windows installer. So the release exes are built on the laptop, copied back, and packed into `Exile-Setup-<version>-unsigned.exe` on a test VM. There is no code-signing certificate, so the name and the first page say "unsigned" (R49).

## 19 Nov 2026: a test build of the service acts only inside the fixture folder

A `dev-escape` build of `exiled` (Windows and Linux) always sets its scope to the fixture folder (`C:\exile-test\fixtures\` or `/var/lib/exile-test/fixtures/`). It does not depend on an environment variable. A Windows service gets no test environment from the SCM, so before this change a test service could enforce on every process of the laptop (R41). Admins and users may also start the service now: starting the enforcer only adds protection, and the uninstaller needs it to ask whether a block runs.

## 19 Nov 2026: an allowed app in a folder the user can write must match its hash

Red-team pass 1 (RT1-01, RT1-04, RT1-11) showed that an allow list could be beaten by putting any exe next to an allowed app in a folder the user owns, or by swapping the allowed file in place. Now:

- An allow entry for a file the user can write (the file, or its folder) matches only when the file's SHA-256 equals the stored one. On Windows the PE names must also match.
- Helpers (R30) are grouped only when the helper file is in a place the user cannot write (for example `Program Files` or `/usr`).
- The hash cache cannot be fooled by restoring a file's time: Linux keys it by the change time and inode; Windows hashes each new process of a user-writable exe.

Cost: an app installed per user (in the user profile) that updates itself during a block is closed until the block ends, because its hash changed. Re-add it after the block. Rigid wins.

## 19 Nov 2026: a script is blocked through its host, never allowed through it

A blocked script (`.sh`, `.bat`, `.ps1`, `.py` and so on) runs inside its host (`dash`, `cmd.exe`, `python`). The block side reads the script path from the host's command line. The allow side never trusts a command line, because the user can set it to anything.

## 19 Nov 2026: known limits after red-team pass 1

- A changed copy of a blocked app (one byte patched, renamed) is a different program. A block list cannot catch it on Linux, and on Windows only when it keeps its PE names. Allow lists are the strong mode; the user guide says so.
- On a computer with several local users, another user can read the status, and while no block is active or scheduled can change settings. While locked, every user can only make things stricter. Exile is built for one-person computers.
- An admin or root user can stop or remove anything (unchanged).

## 19 Nov 2026: known limits after red-team pass 2

- A script whose text is piped into a shell (`bash -c "$(cat game.sh)"`, `bash < game.sh`) has no file name on the command line, so Exile cannot see which script runs. To block scripts, put the shell or interpreter itself on the block list, or use an allow list. The user guide says so.
- Exile checks running processes every 500 ms while a block is active. A process that starts and ends inside one check can finish. A desktop app gives no real use in that time; a kernel hook would be needed to close the gap, and a kernel driver is out of scope.
- Fixed in pass 2: a blocked app started through the Linux program loader (`ld-linux`) and a renamed copy of a shell or interpreter are now caught (RT2-01, RT2-03).

## 19 Nov 2026: red-team pass 3, files named on a command line

- Pass 3 beat the script rule four ways: an option value before the script name, a renamed or hard-linked script, an interpreter that is not on the lists, and a patched interpreter (RT3-01 to RT3-04).
- Decision: Exile stops guessing which argument is the script. For every process, the service resolves the files its command line names (up to 8, using the process's working folder) and hashes the small ones (up to 32 MiB). A block entry matches such a file by path, by name or by SHA-256.
- Why: it does not depend on knowing the interpreter or its options, and a renamed or linked copy keeps its hash.
- Cost: a program that only opens a blocked file (an editor, `cat`) is stopped too while the block runs. That is accepted: the command line can only add blocking, never allow (R1). Exile's own programs and the system list are exempt, so lists can still be edited.
- Files named on a command line are read only while a block can act, and option words are skipped, so an idle computer pays nothing for this rule.
- Known limit: on Windows the hash of a named file is cached by path, size and change time. A user who rewrites a file in place to the same size and sets its time back keeps the old hash; the path and name checks still apply.
- Still a known limit: script text piped into a shell (pass 2).

## 19 Nov 2026: red-team passes 4 and 5, and the limit for hidden scripts

- Passes 4 and 5 beat the pass 3 rule in new ways: a copy of a blocked script over 32 MiB (RT4L-01), and an interpreter pointed at the blocked file through an environment variable such as `BASH_ENV` or `PYTHONSTARTUP` (RT4L-02). Pass 4 on Windows also found three ways to hide the file from the argument scan (RTF7 fixed them).
- Fix (RTF8): a block entry now records its file size. A named file is hashed when its size equals the size of a blocked entry, with no size cap. An entry added before RTF8 has no size, so named files up to 32 MiB are hashed for it, as before. The service also reads these environment variables of each process as extra arguments: BASH_ENV, ENV, PYTHONSTARTUP, PYTHONPATH, NODE_OPTIONS, PERL5OPT, PERL5LIB, RUBYOPT and RUBYLIB.
- Decision: hiding a script from an allowed interpreter in another way is a known limit. Examples are a file descriptor, standard input, text passed to `eval`, an import by module name, or the interpreter's own config file. Each new trick would need one more special case, and there is no end to them.
- How to block scripts for certain: put the interpreter itself on the block list, or use an allow list. The user guide says so.

## 19 Nov 2026: low findings kept as known limits after passes 4 and 5

None of these lets a normal user end or skip a block.

- RT5W-03: the pipe does not refuse a caller because of its user; the per-boot token is the check. ARCHITECTURE.md said otherwise and now matches the code.
- RT5W-05: a normal user can run `exiled uninstall` while no block is active or scheduled. The service stops, but the user cannot remove the tasks, the service or the data, and the SYSTEM task starts the service again within a minute. While locked, uninstall is refused.
- RT5W-07: on Windows the service looks for installed Chrome files only in the SYSTEM profile and Program Files, not in each user's profile. A Chrome installed "for me only" is still caught by name and by its file details; only a renamed copy with its details removed is missed, which is the known limit for patched copies (RT1-03).
- RT5W-08: Exile's own install folder is exempt as a whole. The installer puts it under Program Files, which a normal user cannot write. Do not install Exile in a folder a normal user can write.
- RT4W L2: the Windows service reads process details at 64-bit offsets. The build now fails for any target that is not 64-bit (RTF8), so a wrong build cannot ship.
- RT4W L3: Exile needs Windows 10 or later. On older Windows the service cannot read command lines, so script and file rules do not work.
- RTF9 (RT6W-02): when the scan of a command line hits a size bound, the process is treated as blocked while a block list is active, so filler arguments cannot hide a blocked file.

## 21 Nov 2026: allow lists leave Windows background processes alone

An allow list closed Windows background processes, logged closes that never happened, and froze the window. The lead verified each defect on the laptop. The rules are in SPEC.md (R45, R43 and R34 addenda).

- Decision: under an allow list, a windowless process in a protected Windows folder is not blocked. A window, a user-writable folder, a script host, or an admin, kill or settings tool keeps it enforced. A windowless helper of a blocked app is still blocked (R30), through its parent or the app's install folder. The code is `exempt::is_windowless_background` and `policy::decide_all`.
- Why not a longer exempt list: background processes change with every Windows and app update. The folder rule needs no update; the user cannot write those folders.
- Change to an earlier rule: a failed session lookup used to count as a user session, so that a failure could never exempt a process. It is now "not enforceable". The service has SeDebugPrivilege, so the lookup fails only for a process it cannot open, and then the kill cannot open it either. Blocking it only logged a false close every 500 ms.
- The Windows folder comes from `GetSystemWindowsDirectoryW` once at start. `model::DEFAULT_WINDOWS_DIR` is only the fallback for tests and for a failed read.
- Store apps match without the version (R43 addendum). Only Windows writes `Program Files\WindowsApps`, so the RT1-11 hash rule for user-writable files does not apply there.
- The client times out after 3 s (`exile_client::IO_TIMEOUT`). A request that takes longer (a big file hashed for a new block entry) can call `Client::set_timeout`.

## 21 Nov 2026: the awake clock for the offline lower bound (R26, R27 addendum)

The offline lower bound counts awake time only. The clock must never run ahead of the real time, and a normal user must not be able to set it.

- Windows: `QueryUnbiasedInterruptTime`. It does not count sleep or hibernate. `GetTickCount64` counts sleep, but Windows measures the sleep with the RTC, and the RTC can be set in the firmware while the machine sleeps or hibernates. So `GetTickCount64` could run fast, and it is not used for the bound.
- Linux: `CLOCK_MONOTONIC`. It does not count suspend. `CLOCK_BOOTTIME` adds the suspend time, which the kernel reads from the RTC, so it is not used for the bound. Only root can slew `CLOCK_MONOTONIC`, and root is out of scope.
- 0.1 % of each counted span comes off (rounded up), so clock-rate error cannot push the bound ahead of the real time.
- The bound is saved in the existing sealed `last_trusted`, not in a new state field. Reason: `State` is built field by field in the UI crate and in shared tests, so a new field would break those builds. `last_trusted` is still never later than the real time, so its floor role (R27) holds.
- The count starts when the service starts in each boot. The time before that is not counted. Reason: a boot id that changed while the clock did not reset would otherwise count the same time twice.

What changes if we choose otherwise: with `GetTickCount64` or `CLOCK_BOOTTIME`, a user who sets the firmware clock forward during sleep could end a block early. With the uptime before the service start, the bound could count the same time twice.


## 21 Nov 2026: Windows' essential tools stay open under an allow list (R1 addendum)

The owner asked that Command Prompt, PowerShell, Windows Security and the other essential Windows tools never need to be on an allow list.

- Decision: under an allow list, Command Prompt, PowerShell (5, 7 and the ISE), Windows Terminal, Windows Security, Snipping Tool, the Memory Diagnostic and Windows Backup stay open, with their windowless children. The code is `exempt::is_essential_tool`.
- Change to an earlier rule: the 21 Nov R45 addendum kept script hosts enforced under an allow list. cmd.exe and PowerShell are now open there. A program they start that shows a window still closes, and the service cannot be stopped from them (R36), so the block holds.
- Each tool counts only in the folder Windows installs it to, which a normal user cannot write. A renamed copy elsewhere still closes.
- A block list still closes these tools, and Task Manager and Settings still follow their switches.
- Notepad is not on the list: it is an ordinary app the owner may want to block.

## 21 Nov 2026: a block can be made stricter after it is saved (R18 addendum)

The owner asked to edit a block and its list during the block or once it is scheduled, and chose "stricter edits only".

- Decision: `Change::TightenSchedule` moves the end of a one-time block later, or moves the start of a block that has not started to now. Nothing can move an end earlier, a start later, or remove a block.
- Lists already followed the same rule (R20): during a block, an allow list may only lose apps and a block list may only gain them.
- Repeating blocks are left out: their end is the last day of the repeat, not today's end, so "later" would mean more days, not more minutes. A new block covers that case.
- The window asks the R19 confirm first, because the change cannot be undone.
- A dev build refuses any extension (R40), so a dev block never runs past 5 minutes.

## 22 Nov 2026: the desktop part minimizes blocked apps on Windows (R12 addendum)

A review found that the Minimize block action closed apps on the real Windows service. The service runs in session 0, where EnumWindows sees none of the user's windows. So its minimize found no window, and the engine closed the app. Unsaved work was lost, which Minimize exists to prevent. The tests passed only because the fake platform's minimize always worked.

- Decision: the desktop part (the `--background` process in the user's session) minimizes. It already sends a window report every second. The service now answers that report with the pids to minimize. The desktop part minimizes their windows with `SW_FORCEMINIMIZE`, which does not wait for a hung app. A Store app is minimized through its ApplicationFrameHost frame.
- Fail closed, as R12 says: the app closes when there is no fresh window report, when the desktop part found no window for it, or when the desktop part did not pick the minimize up within 3 seconds. 3 seconds is shorter than the 5-second report age, so a stopped desktop part never leaves an app open longer than before.
- Wire format: `ReportWindows` gets `minimize_failed` with `#[serde(default)]`, so an older report still decodes. The answer stays `Ok` when there is nothing to minimize, so an older desktop part keeps working until a block asks it to minimize.
- Linux is unchanged: the service has no window reports there and uses the platform minimize call.

What changes if we choose otherwise: with the session-0 minimize, Minimize means Close on Windows. With a separate request that the desktop part polls, there would be a second connection and a second cadence for the same data.

## 22 Nov 2026: who may report windows, the start grace, and short paths (R45, R36, R43 addenda)

Red-team findings: any local program could send the service an empty window report, so every app in Program Files counted as windowless and stayed open under an allow list. After every service start, the first report came 10 s or more later, and in that gap the service closed the protected windowless helpers the R45 addendum keeps open. An app started through an 8.3 short path did not match its allow entry and was closed.

- Decision: the service takes window reports only from `exile.exe` in its install folder, in a user session. It reads the caller's path and session from Windows (`GetNamedPipeClientProcessId`, then the process's image path and session) when the pipe connects.
- Known limit: a program that runs as the same user can still start `exile.exe` and change it in memory (a debugger or code injection). That needs real effort; the old hole needed one loop of requests.
- Decision: reports are kept per session. Before, one report from session 1 also decided the processes of every other session, and those counted as windowless. They now count as apps until their own session reports.
- Decision: an empty report is ignored, not trusted. A real desktop always has the taskbar window. What changes if we choose otherwise: with explorer.exe dead and no window open, a session would keep the protected helpers open; with this choice it closes them after 5 s. That case is rare and short.
- Decision: a 30 s start grace. In it, a session with no report yet counts only its protected-folder processes as windowless. Trade-off: for at most 30 s after a service start (boot, install, update, crash restart), a windowed app in a protected folder that the allow list does not name can stay open. The watchdog now starts the desktop part at once, so the first report normally comes in 1 to 3 s and ends the grace early. A user cannot restart the service during a block (R22, R36). What changes if we choose otherwise: without the grace, every start closes Defender helpers, WebView2 and similar helpers until the first report.
- Decision: process paths are expanded with `GetLongPathNameW` (only a path with a `~` needs it). `GetFinalPathNameByHandleW` is not used: it opens the file by path at snapshot time, and a user can point a junction somewhere else after the program started, so a blocked program could look like an allowed one. A short name always names the same entry in the same folder.
- With both: the minimize queue keeps each pid's session, and a report hands over only the pids of its own session. A minimize goes to the desktop part only while the pid's own session has a fresh report; otherwise the app closes.

## 22 Nov 2026: a Change hashes files outside the engine lock (R34 addendum)

A red-team review found that adding an app to a Block list hashed its file while the pipe handler held the engine lock. A game or IDE exe of several GB took up to 30 s. In that time no blocked app closed, the window reports waited and went stale, and the fail-closed window rule then closed windowless helpers.

- Decision: the pipe reads and hashes the files between two short locks. The first lock checks the change and copies the stored entries. The second lock applies the change.
- The identity rules stay the same (RT6W-03, RT8W-02): a stored entry at the same path wins, and a new block entry whose file cannot be read refuses the change.
- When another request changed the stored list during the read, the change is backfilled again with the new stored list, at most 3 times, then refused with "try again".
- The tampered (R35) and dev-length (R40) checks run in both locks.

What changes if we choose otherwise: with the hash under the lock, one large app on a list can freeze enforcement for up to 30 s.
## 22 Nov 2026: the Status and Settings words say what the buttons really do

A red-team review of the Status, Schedules and Settings pages found five places where a button was missing or the text promised something else (findings 1, 2, 3, 6, 7 of the hunt).

- Decision: every running test row under "Also active" carries its own End test, and each End test ends exactly that test (R31). A test can now always be cancelled while a real block leads Status.
- The confirm of "+15 min", "+1 hour" and "Start now" reads the list of the schedule being changed, not the New block page's picked list, and a stretch of a running block names no app that would close (R55).
- The Chrome path, Browse and Allow controls stay disabled while any block may enforce, test blocks included, with a banner that says why (R28). With no trusted time the answer fails closed.
- The caption under the Scheduled rows shows only when a listed row can truly be changed (R18).
- The Settings banner says weaker changes are refused until every block ends; nothing waits and nothing is applied later (R22).

What changes if we choose otherwise: the old words told the user a queued change would come (it never would), the test cancel path vanished whenever a real block held, and the service had to answer each click that the window offered.
## 22 Nov 2026: red-team fixes in the core rules

A read-only red team of the lock rules found no change that ends a block early. It found these gaps, now closed:

- A weekday 7 was saved. It never matches a day, so the repeat never enforced and counted as ended at once. Weekdays are now 0 to 6.
- AddSchedule had no one-year cap; Start now and the tighten change did. A longer block then refused even "+15 min". All three now share the cap.
- The 80-character intention (R53) and the schedule id had no length check in the service.
- With protection off (allowed while nothing is locked), a new block locked the machine and closed nothing. Decision: saving a real block turns protection on. The other choice, refusing the block, would leave the owner with an error and no block; turning it on is the stricter result the owner asked for.
- The allow-list rule for the windowless children of an allowed app ran before the R30 folder tie, so a game's windowless helper started from cmd stayed open while the game closed. The folder tie now also applies to those children.
## 22 Nov 2026: ended schedules leave the saved state (R18 addendum)

The owner's laptop held 17 schedules that had ended, some pointing at lists already deleted. Nothing ever removed them, so the saved state and every status reply grew with each block and each self-check.

- Decision: the service drops a schedule one day after it ended. A cancelled schedule goes one day after its start.
- Why a day: the window's notices and the Status page read only blocks that are running or still to come, so a day keeps a margin and no user-facing state changes.
- An ended schedule cannot enforce again (R18), so dropping it cannot loosen a block.
- Not while trusted time is unknown, and not while the state is tampered (R35): there the lock depends on the schedules that are present.
## 22 Nov 2026: the ui-lists review fixes (findings 1, 2, 3, 4, 5, 7, 8)

The red-team review of the New block page, the Lists page and the Add apps picker found seven real flaws. All are fixed on their own rules' addenda in `docs/SPEC.md`.

- The Schedules form's list picker now reaches the view-model, so the 2-second poll does not reset it and Save schedules the picked list (R16 addendum).
- Schedule ids hold the start, the list and a counter, so two schedules at one start save both (R16, R17).
- One file joins a list once: add by path, add from recent apps and the picker all dedupe with the same case-insensitive compare, and Remove takes every same-path copy (R3 addendum).
- The "will close" line of Start and the confirm counts open Store (UWP) apps, through the ApplicationFrameHost-aware `desktop_window_pids` the service itself uses (R55 addendum).
- The Delete button of one list waits only while that list is used by a running or scheduled block, exactly the service rule; other lists stay deletable (R15 addendum).
- The Add apps picker keeps a second program file that shares a display name (one row per file), told apart by the path on the row (R42 addendum).
- An end not after the start shows its message at once and never opens the "This cannot be undone." confirm (R19 addendum).

Finding 6 (Squirrel `--processStart` shortcuts missing from the scan) was not part of this task; it is fixed by the entry "Squirrel apps show in the picker" below.

## 22 Nov 2026: the Windows service keeps running and keeps quiet (R14, R33, R35, R36 addenda)

A review of the Windows service found five defects. Each fix has a test.

- An app that relaunches every second (OneDrive's FileCoAuth.exe under an allow list, before the entry "OneDrive's FileCoAuth.exe stays open" below) is closed every time; this fix does not change the policy. Its app file gets one "Recently blocked" row and one event per 60 seconds, not one per new process. Reason: one notice, card and log line per relaunch filled the day.
- What changes if we choose otherwise: a per-pid event gives two cards a second for as long as the helper keeps coming back.
- The service log gets an IST time stamp on each line and moves to `service.log.1` at 1 MB. Before, it only started over at a service start and grew for as long as the service ran.
- One failed SCM status report no longer ends the tick thread. Before, the service could show Running and enforce nothing for the rest of the boot.
- The store key is written to a temp file and renamed into place, like the state copies. Before, a power cut mid-write made the next start read the saved state as tampered and drop every list.
- The watchdog starts the UI with the user's own environment, not SYSTEM's.
- The pipe's stop watcher thread ends on every path. Before, a client that went away before the connect left one thread that woke every 15 ms for ever.

## 22 Nov 2026: `exilectl settings` changes only the keys it names

A live check on the owner's laptop ran `exilectl settings action=minimize`. The tool built the new settings from the defaults, so the owner's other switches were reset: Task Manager and Settings blocking came back on, the notices came back on, and the 24-hour clock went off. Windows Settings then closed during the next test block.

- Decision: the tool reads the saved settings first and changes only the keys given. The old test asserted the default reset; it now asserts that untouched keys keep their saved values.
- The tool can now also set `notify_app_blocked`, which it could not before.
## 22 Nov 2026: the picker's same-name rule, narrowed

After the earlier fix (one row per program file), the laptop's picker showed "Microsoft Edge" and "Freedom" twice: a versioned copy of `msedge.exe`, and a copy of `FreedomBlocker.exe` that Windows Installer keeps for a shortcut icon. The owner has asked before for no duplicate rows.

- Decision: one display name plus one file name, where one copy sits in a folder inside the other's folder, is one row, and the shorter path wins. A Store copy and a desktop copy of one app are two installs and keep two rows. Two different programs under one name ("Photos" as `Photos.exe` and as OneDrive's `OneDrive.App.exe`) still show twice, each with its folder.
- `C:\Windows\Installer` paths are junk.
## 22 Nov 2026: a new app gets 3 seconds to show its window under Minimize (R12 addendum)

- Live bug at 06:23 IST on the laptop: with the Minimize action, an app opened during a block was closed in the same second instead of minimized.
- Cause: the process starts before its window, and the desktop part reports windows about every second. The engine saw a blocked process with no window and applied R12's "no window: close".
- Decision: with the Minimize action and window reports on, a blocked process with no window that the engine first saw less than 3 seconds ago waits. It is minimized when its window shows in a report, and closed when it still has none after 3 seconds.
- Why 3 seconds: two to three reports pass, which covers a normal app start. It is under the 5-second report age, so a stopped reporter still fails closed.
- Cost: a blocked app with no window can run up to 3 seconds before it closes, once per new process. The Close action and Linux are unchanged.
- What changes if we choose otherwise: without the grace, Minimize closes every app the user opens during the block.
## 22 Nov 2026: OneDrive's FileCoAuth.exe stays open under an allow list (R1 addendum)

The owner chose to keep FileCoAuth.exe open during allow blocks. It has no window, so it gives nothing to look at. Closing it cost CPU (OneDrive starts it again about twice a second) and can break Office AutoSave to OneDrive.

- Problem: OneDrive installs it in `AppData\Local\Microsoft\OneDrive\<version>\`, which the user can write. A rule by path alone lets any program renamed to FileCoAuth.exe run in a block.
- Decision: it stays open only when all of these hold: the OneDrive folder and depth, `FileCoAuth.exe` as file name and as version-resource name, a valid Authenticode signature whose chain ends in a Microsoft product root (`CERT_CHAIN_POLICY_MICROSOFT_ROOT`), and no window. A renamed program fails the signature. A renamed Microsoft program (Edge, say) fails the version-resource name. It counts as a background part, so its children are not freed and a blocked parent still closes it (R30).
- Cost: the service reads one signature per FileCoAuth.exe process (the file is user-writable, so each new process is checked again). No other file is checked. No revocation and no network fetch, so a snapshot never waits on the network.
- Known limit: a revoked Microsoft certificate is not seen, because revocation is not checked.
- What changes if we choose otherwise: with the path alone, anyone can bypass an allow list with a renamed copy. With no exception, FileCoAuth.exe keeps closing about twice a second.
## 22 Nov 2026: Squirrel apps show in the picker

- Problem: Discord, Slack, GitHub Desktop and other Squirrel apps were missing from Add apps. Their shortcut points to `Update.exe` (dropped as an updater), and their Uninstall key names `app.ico`, not a program.
- Decision: the picker reads the shortcut's `--processStart <name>.exe` argument (or, from the Uninstall key, the file named after the app's folder) and lists that file from the newest `app-<version>` folder next to `Update.exe`. A name with a folder part is refused, so the result stays inside the app's folder.
- Cost: after a Squirrel update the app runs from a new folder, so its list entry stops matching until the user adds it again. This is the same rule as for every user-writable app (R43): a path plus a hash, failing closed. The service and the matching rules do not change.
- What changes if we choose otherwise: listing `Update.exe` would add a program that never runs as the app, so the entry would never match. Leaving it as before hides these apps from the picker.
- Live bug (22 Nov 2026, 13:49 IST, Test mode on the laptop): FileCoAuth.exe still closed. OneDrive.Sync.Service.exe in the same version folder is not listed, so it closed, and the R30 folder tie ("a background part in a blocked app's folder goes with it") closed FileCoAuth.exe too. The platform fields were right (signed, no window, read as the user and as SYSTEM). Decision: the folder tie does not apply to the signed FileCoAuth.exe; a blocked parent still closes it. OneDrive's sync service still closes under an allow list, as before.
## 23 Nov 2026: the window opens on Now; New block is short (R42 addendum)

- Owner: the window opened on New block, which listed every app, the breaks and the allowance and needed scrolling, and Status mixed the present with history. "first thing when i open is to see the current status of block and i dont care about the history i want the present and future block."
- Decision (from an HTML mockup the owner approved): the window opens on Now (present and upcoming blocks only). The menu is Now, Lists, Schedules, Settings. New block opens from Now and shows only the list, the length and Start; the rest sits behind one closed "More options" line. History and checks (focus numbers, Recently blocked, Restart, Health, Notices) move to Settings. Focus again stays on Now and in the tray, not on New block.
- Nothing is removed: every control still exists in one place. No blocking rule changes.
- What changes if we choose otherwise: the first view stays a long form, and the present block sits behind a click.


## 23 Nov 2026: no Until restart; allowance at most 1 free to 3 locked; breaks on Schedules

- Owner's report (screenshots): a schedule saved for tomorrow said "Open now and will close: Google Chrome. Save your work first."; the Schedules summary sent the user to a Status tab that no longer exists; a 4-hour block took a 180-minute allowance, so only 60 minutes were locked; the breaks of a schedule had to be set on New block.
- Decision (owner's words: "keep it 3:1 ratio 4 hours block 1 hour allowance", "keep it in the where i schedule it", "remove the restart the laptop option its too easy to bypass"):
  - An allowance is at most a quarter of the block (15·x minutes for x hours, at most 1440). The core refuses more; the window says the limit first.
  - The Schedules page has its own Breaks row (None, Pomodoro, Allowance), apart from New block's.
  - No new block ends at a restart: neither page offers it and the service refuses it. A stored one still holds until its restart (R20: nothing makes a block weaker).
  - The confirm of a block that starts later names its start ("Lock tomorrow 9:00 AM to 1:00 PM?"), names no open app, and says "When it starts: every other app closes."
- What changes if we choose otherwise: a block could hand back nearly all of its time as allowance, and a restart would end a block.

## 24 Nov 2026: one list, and it is an allow list

- Owner: "what i want is just 1 list being allowed and i cant add another list and also remove the option of the list being to block these apps that is not what micrtomanger is about", then "yes 1 allow list abd in future refuse to revert it".
- Flaw: with several lists, the next block could start on a looser list (for example one with Chrome). Two overlapping allow lists were never looser (R17 takes the intersection); the choice of list was the way out.
- Decision: one allow list. The window shows no New list once a list exists, no Block choice and no list picker. The service refuses a second list, a block list, and a real block on any list but the allow list. The Health check keeps its hidden `check-` block list for its 5-minute test; the block-list enforcement code stays only for it.
- Still open: between blocks the user can add an app to the one list (a block in use refuses it).
- Not changed: `scripts/package-check.sh` (the Linux package check) still makes a block list for its one-minute real block, so it fails until it is rewritten for an allow list. It does not run in the Windows release path.
- What changes if we choose otherwise: a looser second list stays one click away. Agents must refuse to bring block lists or more lists back (owner's instruction).

## 25 Nov 2026: Exile is never stopped or uninstalled (R22 addendum)

The owner's words: "i shouldn't be able to uninstall the app under any circumastance either during the block or when no block is running and throiugh any fucking method". This replaces the R22 rule that uninstall is refused only while locked. Agents refuse a later request to bring the old rule back unless the owner gives it in the same plain words.

- In the app: quit, uninstall and a service Stop are refused at all times. Settings shows no Uninstall button. Updates still work.
- The limit: an administrator can force any program off, by registry, take-ownership, Recovery, a USB boot, or the disk in another PC. The owner's daily account `shree` is an administrator. No app closes that, Cold Turkey and Micromanager included. The fix is on the machine: a standard daily account, an administrator password held only by the server, a BIOS supervisor password with USB boot off, and BitLocker with the recovery key off the Microsoft account. The emergency delay for those passwords is the owner's choice and is pending.
- Dev-escape test builds keep the old rule, so CI can remove its test service. R40 keeps those builds off the laptop's real install.

## 27 Nov 2026: signed apps that update themselves keep their allow entry (R43 addendum)

VS Code updated itself in `AppData`, its SHA-256 changed, and Exile closed it during a block. The owner said yes to the fix.

- Why the signature: a user can swap a file in `AppData`, so the path alone is not proof (RT1-11). A user cannot make a valid signature from a real publisher. The root must be in the machine store, because a user can add a self-made root to the user store.
- Why the PE names too: `OriginalFilename` and `ProductName` are inside the signed part of the file, so another signed program of the same publisher does not pass as VS Code.
- Old entries have no recorded publisher. Requiring one would keep VS Code blocked until the owner adds it again, which a queued block refuses. A real attack would need a paid, verified code-signing certificate and a program with the same PE names.
- Not covered: an unsigned app (the owner's own CleanTube) that updates. The owner adds it again after a block; the owner said it rarely changes.
- Why it was missed: the RT1-11 review checked bypasses only, and the R43 Squirrel addendum accepted "add the app again" without asking the owner or checking how often it happens. No test had an app update.

## 9 Dec 2026: Notepad, the sign-in prompt and waking from sleep

The owner found Exile closing Notepad, which is on the allow list. The service log and the laptop showed three problems. The owner said yes to fixing all three.

- Notepad (R43): the app and the service read a file's PE names in different ways. Store Notepad names the version table `000004b0` and stores its strings in `040904B0`. The app tried the usual tables and found the names; the service tried only the named table and found none. The entry and the running file then differed, so the service closed Notepad. Decision: one reader, `exile_client::pe_strings`, for both. It tries `040904b0`, `040904e4`, `000004b0`, then every pair the file names. The usual tables come first because every stored entry was read in that order.
- The sign-in prompt (R1 addendum): `CredentialUIBroker.exe` in System32 is the password, PIN and Windows Hello prompt that apps open. The owner chose to keep it open like the other essential Windows tools. Only the System32 copy counts.
- Waking from sleep (R45 addendum): the report age counted the sleep (`GetTickCount64`), so at the first tick after a wake the last report looked hours old. Every process then counted as an app, and the allow list closed the touchpad, audio and graphics helpers (log: 7 Dec 10:52 to 10:53 and 8 Dec 01:24, both at a sleep or a wake in the Windows event log). Decision: every report time counts awake time (`QueryUnbiasedInterruptTime`), and the desktop part reconnects after 0.2 s when a working link breaks. The fail-closed rule stays: a stopped desktop part still closes everything after 5 s of awake time. The owner chose this over keeping driver helpers open, which would trust more programs in the Windows folder.
- What changes if we choose otherwise: without one reader, any app whose version table differs from its label is closed although it is listed. Without awake time, each wake closes the helpers again.

## 11 Dec 2026: GitHub Desktop, a signed app that starts another file of its own

The owner found Exile closing GitHub Desktop, which is on the allow list. "Again a problem, similar bug as notepad."

- Facts (laptop, 11 Dec 2026): the service log says `AppBlocked GitHubDesktop.exe` at 19:53:25 for `AppData\Local\GitHubDesktop\app-3.7.2\GitHubDesktop.exe`. The list entry is `AppData\Local\GitHubDesktop\GitHubDesktop.exe` (401 KB). The Start menu shortcut names that file: it is the Squirrel launcher, and it starts the real program in `app-3.7.2`. Both files are signed by GitHub, Inc. (valid), and both name `electron.exe` and `GitHub Desktop` in their version resource. The hashes differ.
- Cause: the real program is another file, user-writable, with a window. RT1-11 keeps the R30 folder tie off for user-writable files, and the 27 Nov signed-update rule covered only the entry's own path. So no rule matched it.
- Decision: a file below the entry's folder is the same app when it is signed by the publisher the entry recorded and its PE names are equal. A Squirrel `app-<version>` entry counts its parent folder, so Discord-style entries survive an update too. An entry with no recorded publisher keeps the old rule.
- Why it keeps happening (Notepad, VS Code, GitHub Desktop): every rule was written from one fixture of how an app is laid out, and no test ran against the apps really installed on the laptop. Each new layout (a Store version table, a self-update, a launcher) then broke on the owner's machine first.
- Also fixed: `OpenProcess` error 87 means the process had already exited (an app's helpers closing with it). The log called it a possible DACL attack (RT6W-01); it now logs nothing for it.
- What changes if we choose otherwise: every Squirrel app (GitHub Desktop, Discord, Slack outside the Store, Teams classic) closes during a block although it is listed, and again after each update.
