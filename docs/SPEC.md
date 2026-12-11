# Exile spec

Frozen for the first build on 17 Nov 2026. A later change adds a requirement. It does not delete one.

Each requirement has one test. The test name is the requirement id in lower case, with a short suffix. Example: `r01_allowlist_blocks_other_apps`.

The product name is Exile. It runs on Windows and on Linux. The two builds share one list format and one lock rule.

## Words

- A **list** is a named set of apps. It is an allowlist or a blocklist.
- A **block** is a time span in which a list is enforced.
- **Stricter** means more apps blocked, a longer end, or a tighter option. It never means a shorter block or a newly allowed app.
- **IST** is Asia/Kolkata.

## Parity

### R1 Allowlist

While an allowlist block is active, a checked app may run. Every other app is blocked.

On Windows, a process with no window that a checked app started (also through a chain of such processes) is part of that app and may run: the shells, git and build tools an allowed editor uses. A child that shows a window is an app of its own and is blocked. A blocklist still blocks what it names (21 Nov 2026). Test: `allowed_app_keeps_its_windowless_children`.

On Windows, the essential Windows tools may run without being checked: Command Prompt, PowerShell (also PowerShell 7 and the ISE), Windows Terminal, Windows Security, Snipping Tool, the Memory Diagnostic, Windows Backup and the Windows sign-in prompt (`CredentialUIBroker.exe`, 9 Dec 2026). Each counts only in the folder Windows installs it to. Their windowless children may run too. A blocklist still blocks them, and Task Manager and Settings still follow their switches (21 Nov 2026, owner's request). Test: `allow_list_keeps_essential_windows_tools`.

Addendum (22 Nov 2026, owner's choice): on Windows, OneDrive's FileCoAuth.exe may run without being checked. It is the windowless helper that lets Office save and co-edit OneDrive files. OneDrive installs it in the user's own AppData folder, which the user can write, so all four must hold: it sits in a version folder right below OneDrive's folder (`AppData\Local\Microsoft\OneDrive`, `Program Files\Microsoft OneDrive` or `Program Files (x86)\Microsoft OneDrive`), its version resource names it `FileCoAuth.exe`, it carries a valid signature that ends in a Microsoft root, and it has no window. Its children are not freed with it, a blocked parent still closes it (R30), and a blocklist still blocks it. OneDrive's other programs in the same folder (such as `OneDrive.Sync.Service.exe`) still close under the allow list, and that does not close FileCoAuth.exe: the R30 folder tie does not apply to it. Test: `allow_list_keeps_signed_onedrive_coauth`.

Test: `r01_allowlist_blocks_other_apps`.

### R2 Blocklist

While a blocklist block is active, a checked app is blocked. Every other app may run.

Test: `r02_blocklist_allows_other_apps`.

Addendum (24 Nov 2026, owner: "just 1 list being allowed and i cant add another list and also remove the option of the list being to block these apps"): the user cannot make a block list. The window has no Block choice; the service and `exilectl` refuse one. A real block never runs on a block list, even one left in an old state file. Only the Health check's hidden test list (id `check-…`) is a block list, and it carries only its 5-minute test block. The owner also said to refuse any later request to bring block lists back. Test: `one_allow_list_only`.

### R3 Recent apps

The user can add an app from a list of apps opened in the last session.

Test: `r03_add_recent_app`.

Addendum (22 Nov 2026): one file joins a list once. Adding by path (R4) and adding a recent app skip a file the list already holds, with the same case-insensitive compare the picker uses (R43), and say "That app is already on the list" instead. Remove still takes every same-path copy an imported list may hold. Test: `ux_one_file_joins_the_list_once`.

### R4 Pick an exe

On Windows the user can browse to an `.exe`. On Linux the user can browse to an executable file.

Test: `r04_add_exe_by_path`.

### R5 Import

The user can import a list from a file. A bad file does not change the saved list.

Test: `r05_import_list`.

### R6 Export

The user can export a list to a file. A second import of that file restores the same apps.

Test: `r06_export_round_trip`.

### R7 Timer

The user can run a block until a date and time.

Test: `r07_timer_ends_at_chosen_time`.

### R8 Until restart

The user can run a block that ends at the next restart of the machine. Sleep is not a restart.

Test: `r08_until_restart`.

Addendum (23 Nov 2026, owner: "remove the restart the laptop option its too easy to bypass"): no new block ends at a restart. New block and Schedules offer only a fixed length or a fixed end time, and the service refuses a new Until-restart schedule. A block of this kind that was saved before the change still holds until its restart, because nothing may make a block weaker (R20). Tests: `r08_until_restart`, `r08_until_restart_is_refused`, `r21_until_restart_is_gone`.

### R9 Breaks

The user can set a repeating work span and break span. During a break, the block does not enforce. When the break ends, the block enforces again. The block end does not move later because of a break.

Test: `r09_break_pauses_enforcement`.

Addendum (23 Nov 2026, owner: "4 hours block 1 hour allowance"): an allowance is at most one free minute for every three locked ones, so at most a quarter of the block. For a block of x hours the largest allowance is 15·x minutes (a 4-hour block allows 60), and never more than 1440. The service refuses a larger one, and the window says the limit before Save or Start. A schedule saved before the change keeps its allowance. The Schedules page has its own Breaks row (None, Pomodoro, Allowance), so a schedule's breaks are set where the schedule is made; New block keeps its own. Tests: `validation_rules`, `owner_allowance_is_at_most_one_free_to_three_locked`.

### R10 Task Manager

The user can turn on a block of Task Manager on Windows and of the process-kill tools on Linux (`kill`, System Monitor when it is the same binary). The switch applies to the next save. It does not weaken an active block.

Only this switch closes Task Manager. An allow list that does not name it does not close it (21 Nov 2026).

Test: `r10_block_task_manager`.

### R11 Settings

The user can turn on a block of the system settings app. Only this switch closes it. An allow list that does not name it does not close it (21 Nov 2026).

Test: `r11_block_settings`.

### R12 Block action

The user chooses one action: minimize, or close. Minimize uses the platform minimize call. If the app has no window, Exile closes it. Close stops the process.

Test: `r12_minimize_or_close`.

Addendum (22 Nov 2026): on Windows the service runs in session 0 and cannot see or minimize the user's windows. So the desktop part of the app does the minimize: the service answers its window report with the pids to minimize (`Response::Minimize`), and the desktop part minimizes their top-level windows, a Store app through its ApplicationFrameHost frame. Exile still closes the app when nobody can minimize it:

- there is no fresh window report (the desktop part does not run);
- the desktop part found no window for the pid (`minimize_failed` in its next report);
- the desktop part did not pick the minimize up within 3 seconds.

On Linux the service still uses the platform minimize call. Tests: `r12_minimize_goes_through_the_desktop_part_on_windows`, `r12_window_report_answers_the_pids_to_minimize`.

Addendum (22 Nov 2026, new-app grace): with the Minimize action on Windows, a blocked app that has just started is not closed only because its window is not in the window report yet. An app shows its window a moment after its process starts, and the desktop part reports about every second. So a blocked process with no window that the service first saw less than 3 seconds ago is left alone for that tick. When a report shows its window, it is minimized as above. When it still has no window after 3 seconds, Exile closes it (fail closed). The Close action and Linux close at once, as before. The policy does not change. Test: `r12_new_app_waits_for_its_window_before_close`.

### R13 24-hour clock

The user can show times as 24-hour times. The stored instant does not change.

Test: `r13_clock_format`.

### R14 Notifications

Exile can show a notice when a block starts, when a break starts, when a break ends, and when a block ends. The user can turn each notice off. Turning a notice off does not stop enforcement.

Test: `r14_notifications`.

## Lists and schedules

### R15 Named lists

The user can save any number of lists. Each list has a name. Example names: Coding, Study, Deep work.

Test: `r15_named_lists`.

Addendum (24 Nov 2026, owner): there is exactly one list, an allow list. New list shows only while there is none; a second list is refused by the window and by the service. New block and Schedules always use that list and offer no list choice. The list can be deleted only when no block uses it, and then one new list can be made. Tests: `one_allow_list_only`, `ux_list_edits`.

Addendum (22 Nov 2026): the Delete button of one list waits only when that list is used by a running or scheduled block — the service's own rule (`list_in_use`) — not while any block on another list runs.

### R16 Schedule fields

A schedule has a list, a start date and time, an end date and time, and an optional repeat. The length may be minutes or months. The repeat is daily, or a set of weekdays.

Test: `r16_schedule_fields`.

Addendum (22 Nov 2026): the service refuses a weekday outside 0 (Monday) to 6 (Sunday), a one-time block longer than one year, an intention over 80 characters (R53), and a schedule id that is empty or over 64 characters. The window never sends these; the service checks them for any caller. Test: `add_schedule_bounds_and_protection`.

Addendum (22 Nov 2026): every schedule id is unique — the start, the list, and a counter when both repeat. Two schedules that share one start save both (R17). The Schedules form's own list pick reaches the view-model at once, so the 2-second poll writes the same list back and Save blocks the picked list; a stale pick clamps to the last list like the Lists and Start picks. Tests: `ux_two_schedules_of_one_start_save_both`, `ux_the_schedules_list_pick_stays_over_polls`.

### R17 Overlap

Two schedules may sit back to back. Two schedules may overlap. The enforced set is the stricter union: an app is allowed only when every active allowlist allows it, and an app is blocked when any active blocklist blocks it.

Test: `r17_overlap_union`.

### R18 Permanent schedule

After the user saves a schedule, Exile rejects an edit, a shorter end, or a delete until that schedule has ended.

Test: `r18_saved_schedule_is_fixed`.

Addendum (21 Nov 2026, owner's choice: stricter edits only): a one-time block with an end time may still be made stricter, while it runs or before it starts. It may end later, and a block that has not started may start now. The Status page offers "+15 min" and "+1 hour" on the running block, "+15 min" on the other active blocks, and "Start now" and "+15 min" on each scheduled block, each after the R19 confirm. A repeating block, a test block and a block until restart cannot be changed. A block lasts at most one year. Tests: `r18_running_block_can_end_later`, `r18_scheduled_block_can_start_now_and_end_later`, `r18_tighten_refuses_what_it_cannot_do`.

Addendum (22 Nov 2026): the Status caption under the Scheduled rows shows only when a listed row carries its Start now and +15 min buttons (a one-time block with an end time), and its words name those rows. Repeating and until-restart rows sit in the same list with no buttons and get no promise. Test: `scheduled_caption_shows_only_when_a_row_can_change`.

Addendum (22 Nov 2026): the service drops a schedule from the saved state one day after it has ended (a cancelled one, one day after its start). An ended schedule can never enforce again, so this changes no block. It keeps the saved state and each status reply small. Nothing is dropped while trusted time is unknown or the state is tampered (R35). Tests: `r18_prunable_only_a_day_after_the_end`, `ended_schedules_leave_the_state_after_a_day`.

### R19 Confirm

Before a save that cannot be undone, the UI shows the words "this cannot be undone" and waits for a second confirm.

Test: `r19_confirm_before_save`.

Addendum (22 Nov 2026): the confirm never opens over a save the core would refuse. When the end is not after the start (new block: an "Ends at" in the past; Schedules: an end before its start), the UI shows "The end is not after the start. Pick a later end time." at once and sends nothing. Test: `ux_a_past_end_never_opens_the_confirm`.

### R20 Stricter only

During an active or future schedule, the user may add a block. The user may not remove one.

Test: `r20_stricter_only`.

### R21 Start now

The user can start a block now with a chosen list and a duration. It uses the same lock rules as a schedule.

Test: `r21_start_now`.

## Lock

### R22 Locked actions

While any block is active or scheduled, these actions fail:

- quit
- uninstall
- turn protection off
- edit an active list
- change the clock used by Exile
- loosen a setting

Test: `r22_locked_actions_fail`.

Addendum (22 Nov 2026): the Settings page banner says a change that makes Exile weaker is refused until every block ends. Nothing waits and nothing is applied later.

Addendum (25 Nov 2026, owner's words: "i shouldn't be able to uninstall the app under any circumastance either during the block or when no block is running and throiugh any fucking method"):

- Quit and uninstall fail at all times, with or without a block, and with trusted time known or not.
- The Windows service never accepts a Stop control. `exiled uninstall` and `uninstall-check` exit 3 without asking the service, so a stopped or killed service opens nothing.
- Windows Settings and Control Panel show no Uninstall button (`NoRemove`). The Start menu has no Uninstall shortcut.
- On Linux, `apt remove` and `apt purge` are refused. An upgrade still works, and the new package restarts the service.
- An update from a new installer still works. It renames the running files, and the service restarts into the new `exiled.exe`.
- Only a dev-escape test build, which is never shipped (R40), keeps the old rule, so CI can remove its test service.
- Limit: an administrator account can still force any program off (Windows or BIOS settings, offline disk access). That is closed on the machine, not in the app (DECISIONS, 25 Nov 2026).

Tests: `never_quit_or_uninstall`, `r22_locked_actions_fail`, `part5_uninstall_check_lines`.

## Time

Addendum (22 Nov 2026): saving a real block (a schedule or Start now, not a test) turns protection on. A block with protection off would lock the machine and close nothing. Test: `add_schedule_bounds_and_protection`.

### R23 Trusted time

Exile asks at least two NTP pools and reads the HTTPS `Date` header from at least two large sites. It drops outliers. The accepted instant is IST.

Test: `r23_trusted_time_sources`.

### R24 Monotonic anchor

Between checks, elapsed time comes from a monotonic clock. It does not come from the PC clock.

Test: `r24_monotonic_between_checks`.

### R25 Clock changes

A change to the PC clock or the PC time zone does not end a block early and does not move a schedule.

Test: `r25_clock_change_ignored`.

### R26 Offline

If the network check fails, the block keeps running on the monotonic clock. Uncertain time never ends a block early.

Test: `r26_offline_does_not_end_early`.

### R27 Sleep and reboot

A block survives sleep, hibernate, and reboot. The next online check resyncs trusted time. If the trusted end is already past, the block ends. If trusted time is still unknown, the block stays on.

Test: `r27_survive_reboot`.

### Addendum to R26 and R27 (21 Nov 2026): the offline lower bound

Defect: after a reboot with no network, trusted time is unknown, so a 25-minute block stayed on until the network came back. An allow list then also blocked the browser and the Settings app needed to get online.

- The service keeps a lower bound of the real time. It is the saved `last_trusted` plus the awake time counted since. Awake time comes from a clock that never counts sleep and that a normal user cannot set (see `docs/DECISIONS.md`). 0.1 % of the counted time comes off for clock-rate error.
- While trusted time is unknown, the service moves `last_trusted` on to this bound and saves it in the sealed state about once a minute and when the service stops. So the bound carries over each offline reboot.
- With trusted time unknown, a timed block whose last end is at or before the bound ends. Every other block stays on, as R26 and R27 say.
- The bound is never later than the real time, so uncertain time still never ends a block early (R26). The PC clock and the time zone are never read (R25).
- When trusted time returns, trusted time wins, as before.
- A bad clock reading (it went back, or the call failed) moves nothing. A state file that fails its seal loads as tampered (R35).
- Until-restart blocks (R8) and test mode (R31) do not change.
- Cost: sleep time, the time before the service starts, and up to one minute before an unclean stop are not counted. So offline, a block can end a little later than its end, never earlier.

Tests: `r27_offline_reboot_ends_by_awake_time`, `r27_offline_reboot_before_end_stays_on`, `r25_offline_bound_ignores_clock_and_sleep`, `r35_bad_awake_reading_keeps_block_on`, `r27_trusted_time_overrides_bound`, and the `offline_bound` tests in `exile-core/tests/time.rs`.

## Chrome and hard cases

### R28 Chrome default

Chrome is blocked in every list until the user adds that exact install from the settings window while no block is active and none is scheduled.

Test: `r28_chrome_blocked_by_default`.

Addendum (22 Nov 2026): the window disables the Chrome path, Browse and Allow controls while any block may enforce, test blocks included — the service refuses AllowChrome then with the same words — and the Settings banner says so. With no trusted time the answer fails closed. Test: `r28_chrome_allow_is_refused_while_a_test_runs`.

### R29 Chrome copies

These are blocked even when Chrome is not on a list: `chrome.exe`, a renamed copy, a portable copy, and Chrome started by another app to open a link.

Test: `r29_chrome_copies_blocked`.

### R30 Many processes

Exile treats helper processes as the same app as the parent when they share the install path. An app with no window is still enforced.

Test: `r30_multiprocess_and_no_window`.

Addendum (22 Nov 2026): on Windows, a windowless process that an allowed app started (the R1 allow-list rule for children) is still blocked when it runs from the install folder of an app the block closes, or below it. Test: `freed_child_in_a_blocked_apps_folder_still_closes`.

### R31 Test mode

Test mode lasts 5 to 10 minutes. The user can cancel it at any time. It ends by itself at the deadline. Cancel is refused for a normal block.

Test: `r31_test_mode_cancel`.

Addendum (22 Nov 2026): the End test button is on the Status hero and on every running test row under "Also active", and each ends exactly that test, so a test can always be cancelled while a real block leads Status. Tests: `r31_end_test_reads_its_row_beside_a_real_block`, `ux_end_test_cancels_running_tests_only`.

### R32 Frozen allowed app

The user can start an allowed app again when it has stopped. That action does not stop the block and does not allow a different app.

Test: `r32_restart_allowed_app`.

## Program shape

### R33 Windows service

On Windows, a service running as SYSTEM enforces the block.

Test: `r33_service_enforces`.

### R34 UI

The UI is a native window. It does not embed a browser. It talks to the service on a local pipe. The pipe checks the caller.

Test: `r34_ui_pipe`.

### R35 Stored state

Config and state are tamper-evident. A normal user cannot write them. A bad edit does not loosen a block.

Test: `r35_tamper_evident_state`.

### R36 Watchdog

If the service or the UI stops during a block, a watchdog starts it again.

Test: `r36_watchdog_restarts`.

### R37 UI closed

Enforcement continues while the UI is closed.

Test: `r37_enforce_without_ui`.

### R38 Performance

Idle CPU stays under 1 percent. The service and UI together stay under 80 MB. The UI cold start is under 2 seconds. The numbers are written into `docs/PROGRESS.md`.

Test: `r38_performance_budget`.

### R39 Linux

Linux enforcement is a root systemd service. Lists, schedules, the lock, and time rules match Windows.

Test: `r39_linux_same_rules`.

### R40 Debug escape

A debug build may contain a developer escape. A release build must not contain it. The escape cannot extend past 5 minutes.

Test: `r40_no_escape_in_release`.

### R41 Owner account

Tests do not start a long block on the `shreevarna` account. A block used in a test lasts at most 5 minutes, and it runs in a test user, a sandbox, or a VM.

Test: `r41_no_long_lock_on_owner_account`.

## Added on 19 Nov 2026

These lines come from the owner's prompt and were missing from the first freeze. They add rules. They do not remove one.

### R42 Five tabs

The window has the tabs Settings, Lists, Duration, Breaks, and Start, in that order, as in Micromanager. A Status tab shows what is active now and what is scheduled. A Schedules tab lists saved schedules. Duration, Breaks and Start show together on one New block page, as Micromanager shows them on one screen (owner, 20 Nov 2026); the window opens there. Add apps lists the apps installed on the computer, with a search and a tick per app.

Test: `r42_ui_tabs`.

Addendum (23 Nov 2026, owner's redesign): the window opens on **Now** (the former Status tab), which shows only the present and the future: the block that holds now (countdown, intention, break state, +15 min and +1 hour, End test), the other active blocks, the allowance, and the upcoming blocks (with Start now and +15 min where R18 allows them). The sidebar shows Now, Lists, Schedules and Settings; New block opens from a button on Now and keeps Now marked. With no list yet, the window opens on New block, which makes the first list. New block shows, with no scrolling, the list (its name, kind and app count; the apps are edited on Lists) and the length (30 min, 1 h, 2 h, 4 h, Ends at…); one closed "More options" line holds the other lengths (15 min, 8 h, an exact length), the breaks, "What will you do?" and Test mode. The Start bar keeps the R55 summary. Settings now holds the focus numbers (R56), Recently blocked (R57), Restart a frozen app (R32), Health with Run check, Notices (R14) and the trusted-time line. No rule of what is blocked changes. Test: `r42_ui_tabs`.

Addendum (22 Nov 2026): the Add apps picker shows one row per program file. Two programs that share a display name — a desktop install and its Store package, say — both stay, told apart by the path each row shows; no row hides behind another's name. Tests: `the_picker_keeps_same_name_apps_of_different_files`, `tidy_keeps_one_row_per_file_two_rows_for_two_files_of_one_name`.

Addendum (22 Nov 2026, Squirrel apps): apps that the Squirrel installer puts in the user's AppData (Discord, Slack, GitHub Desktop) show in the picker as their real program. Their Start menu shortcut starts `Update.exe --processStart <app>.exe`, and their Uninstall key names `Update.exe --uninstall`. The picker lists `<app>.exe` from the newest `app-<version>` folder next to `Update.exe` (newest by version numbers). `Update.exe` itself never shows. When Squirrel updates the app, it moves to a new folder: a signed app still matches (R43 addendum, 11 Dec 2026); an unsigned one no longer matches, as for any user-writable app (R43), and the user adds the app again. Tests: `lnk_arguments_read_after_the_link_info`, `squirrel_start_names`, `squirrel_app_is_the_newest_copy`.

Addendum (22 Nov 2026, later): one program found under one name and one file name in a folder and a folder inside it (Edge's versioned `msedge.exe` copy) gives one row, the shorter path. A second install elsewhere (a Store copy and a desktop copy) keeps its own row. Copies under `C:\Windows\Installer` are never shown. Test: `tidy_keeps_one_row_for_one_program_in_two_folders`.

### R43 App matching

An app entry stores the exe path, the file name, and on Windows the PE `OriginalFilename` and `ProductName`, and a SHA-256 of the file.

- An allowlist entry matches a process when the path is equal (case-insensitive on Windows) and the stored PE names are equal. On Linux the path is equal and the file is not writable by the user, or the SHA-256 is equal.
- A blocklist entry matches when any of these is equal: the path, the SHA-256, the pair `OriginalFilename` plus `ProductName`, or the file name.

Test: `r43_app_matching`.

### R44 Chrome detection

A process is Chrome when any of these is true: the PE `ProductName` is `Google Chrome`; the PE `OriginalFilename` is `chrome.exe`; the file name is `chrome.exe`, `chrome`, or starts with `google-chrome`; the SHA-256 equals an installed Chrome binary that the service found. Any Chrome profile (`--profile-directory`, `--user-data-dir`) is the same app. Blocking is per process. Other apps keep running.

Test: `r44_chrome_detection`.

### R45 System exemption

A fixed set of system processes is never blocked (see `docs/DECISIONS.md`). On Windows, processes in session 0 are not enforced. Admin and kill tools are not in the set.

Test: `r45_system_exempt`.

### R46 Repeat end

A repeat has a last date. One occurrence lasts at most 24 hours. Repeats are computed on IST days.

Test: `r46_repeat_needs_end`.

### R47 Test scope

A debug build can limit enforcement to a fixture folder. The release build does not contain the scope. A debug block lasts at most 5 minutes.

Test: `r47_test_scope_debug_only`.

### R48 CI

`scripts/ci-windows.ps1` runs on `shreevarna`. `scripts/ci-linux.sh` runs on the InstaBox VMs. Each prints one line `PASS` or `FAIL` with counts, and exits non-zero on any failure. Neither runs on Omen or on GitHub Actions. The Windows script returns the laptop to a clean state at the end.

Test: `r48_ci_scripts`.

### R49 Packages

The build makes `Exile-Setup.exe` (signed, or labelled unsigned in its name and its first page), a portable zip, a `.deb`, and an AppImage. Each is built from `dev`.

Test: `r49_packages_build`.

### R50 UX targets

Start now takes 3 clicks or fewer from the open window. Creating a schedule takes under 30 seconds with UI automation. Each tab works with the keyboard alone.

Test: `r50_ux_targets`.

### R51 Documents

`docs/linux-port.md`, `docs/PLAN.md`, `docs/REDTEAM.md`, `docs/UX-SCORES.md`, and `docs/USER-GUIDE.md` exist. The user guide covers lists, schedules, Start now, test mode, and what cannot be undone.

Test: `r51_docs_present`.

### R52 Regression tests

Every bug that is found gets a test that fails before the fix.

Test: the review checklist in `docs/PLAN.md`. A commit that fixes a bug names its regression test.

## Added on 21 Nov 2026

These lines come from defects the lead verified on the owner's laptop. They add rules. They do not remove one.

### R45 addendum: background processes and processes Exile cannot act on

- Under an allow list only, on Windows, a process with no visible window whose file lives in a protected folder is not blocked. The protected folders are the Windows folder, Program Files, Program Files (x86), `ProgramData\Microsoft\Windows Defender`, and WindowsApps (inside Program Files), all on the drive of the Windows folder. Example: `SECOCL64.exe`, `DefenderSessionHelper.exe`, `msedgewebview2.exe`.
- These stay enforced: a process with a window; a process in any other folder (AppData, Downloads, Desktop, another drive, and the subfolders of the Windows folder that a normal user can write, such as `Temp` and `Tasks`); a path with a `.` or `..` part; script hosts other than the R1 essential tools (Command Prompt and PowerShell); admin, kill and settings tools; Chrome (R28, R29); Task Manager (R10) and Settings (R11).
- R30 still holds: a windowless process in a protected folder is blocked when its parent is blocked, or when it runs from the install folder of a blocked app or below it.
- Block lists do not change. On Linux there is no window data, so this rule does not apply there.
- On every system, a process is not enforced when Exile cannot act on it: pid 0 and pid 4 on Windows, a process with no file path, and a process whose session could not be read.
- A closed or minimized app gets a "Recently blocked" row and a notice only when the close or the minimize worked.
- The Windows folder is the one Windows reports (`GetSystemWindowsDirectoryW`, then `%SystemRoot%`), never a fixed `C:\Windows`. Program Files, ProgramData and Users are read on its drive.
- `ShellHost.exe` (System32) and `SearchApp.exe` (SystemApps) are in the exempt set.

Tests: `r45_addendum_allowlist_keeps_windowless_system_processes`, `r45_addendum_counter_cases_stay_blocked`, `r45_addendum_r30_helpers_of_a_blocked_app_stay_blocked`, `r45_addendum_pid_0_4_and_empty_path_are_not_enforced`, `r45_addendum_windows_folder_comes_from_the_platform`, `r45_unknown_session_is_skipped`, `r14_failed_kill_is_not_recorded`, `r45_shellhost_and_searchapp_are_exempt`, `r45_exempt_set_follows_the_windows_folder`, `r30_shared_folders_follow_the_windows_folder`.

### R45 addendum (22 Nov 2026): window reports and the start grace

On Windows the service sees no desktop windows; the desktop part of the app (`exile.exe --background`) reports them every second.

- Only `exile.exe` in Exile's install folder, running in a user session (not session 0), may report windows. The service reads the caller's file path and session from Windows when the pipe connects, never from the request. A report from any other program is refused with an error and changes nothing.
- A report counts only for the processes in the caller's own session. A process in a session with no fresh report counts as an app (has a window).
- A report with no windows at all is ignored. A real desktop always shows the taskbar, so an empty report is a broken or lying reporter. That session fails closed once its last real report is 5 s old.
- The start grace: for 30 s after the service starts, a session that has sent no report yet does not fail closed for the protected folders. A process there counts as windowless, so the rule above keeps it open. A process in any other folder still closes. The first report of a session ends its grace. After 30 s with no report, every process of that session counts as an app again.
- R36: the watchdog checks for the desktop part at once when the service starts, then every 10 s. It does not wait 10 s first.
- Addendum (9 Dec 2026): every report time (the 5 s age, the start grace, the minimize hand-off and the new-app grace) counts awake time only, not the time the computer sleeps. The last report before a sleep still counts for the rest of its 5 s after the wake. When its link to the service breaks after working, the desktop part opens a new one after 0.2 s instead of 2 s.

Tests: `window_report_age_does_not_count_sleep`, `window_reports_only_from_the_desktop_app`, `window_reports_are_per_session_and_empty_ones_are_ignored`, `start_grace_keeps_protected_helpers_until_the_first_report`, `first_report_ends_the_start_grace`, `window_reports_decide_the_background_rule`.

### R43 addendum: Store apps

An allow-list entry under `Program Files\WindowsApps` matches by the package name, the resource id, the publisher id, and the exe path inside the package. The version and the architecture in the package folder name do not count, so a Store update keeps the entry. The PE names must still be equal. Another exe of the same package is the same app (R30). The same layout outside the real WindowsApps folder does not match.

Test: `r43_store_app_update_keeps_the_allow_entry`.

### R43 addendum (27 Nov 2026): signed apps that update themselves

Defect: VS Code in `AppData` updated itself, so `Code.exe` had a new SHA-256. The RT1-11 rule then closed it during a block, although it was on the allow list. A queued block also refused to add it again, so VS Code stayed blocked all day.

- On Windows, an allow entry for a user-writable file still matches a file with another SHA-256 when all of these are true:
  - the running file has a valid Authenticode signature;
  - the signer's chain ends in a root of the machine's own Root store (a normal user can add a root only to the user's store);
  - the entry has a product name, and the PE names (`OriginalFilename`, `ProductName`) are equal;
  - if the entry recorded its publisher, the publisher (the signer's full subject) is the same.
- A new entry records its publisher (`AppEntry.signer`). Entries saved before this day have none; for them a trusted signature and equal PE names are enough.
- An unsigned app, an app signed by another publisher, and Linux keep the RT1-11 rule: only the exact file matches.
- The service reads the signature only for user-writable files, with no revocation check and no network fetch.

Tests: `r43_signed_app_update_keeps_the_allow_entry`, `r43_trusted_signer_reads_the_publisher`.

### R43 addendum (11 Dec 2026): a signed app's own folder

Defect: GitHub Desktop was on the allow list as `AppData\Local\GitHubDesktop\GitHubDesktop.exe`, the Squirrel launcher its Start menu shortcut names. The launcher starts the real program, `app-3.7.2\GitHubDesktop.exe`, a different file with a window. That file is user-writable, so the R30 folder tie did not apply (RT1-11), and the allow list closed GitHub Desktop (laptop log, 11 Dec 2026 19:53:25).

- On Windows, an allow entry for a user-writable file also matches another user-writable file when all of these are true:
  - the entry recorded its publisher, and the running file has a valid signature from the same publisher (the rules of the 27 Nov addendum);
  - the entry has a product name, and the PE names (`OriginalFilename`, `ProductName`) are equal;
  - the file is in the entry's folder or below it, and that folder is not shared (R30). When the entry sits in a Squirrel `app-<version>` folder, the app's folder is the one above it, so the next Squirrel update still matches.
- An entry with no recorded publisher, an unsigned file, another publisher, another product, and Linux keep the RT1-11 rule.
- This replaces "the user adds the app again" in the Squirrel addendum (R50) for signed Squirrel apps.

Tests: `r43_signed_launcher_entry_keeps_its_real_program`, `r43_signed_squirrel_entry_survives_a_version_folder_move`.

### R43 addendum (22 Nov 2026): short paths

On Windows a process path is matched in its long form. A program started through an 8.3 short name (`C:\PROGRA~1\MyApp\app.exe`) is matched as `C:\Program Files\MyApp\app.exe`, so it still matches its allow entry. A `\\?\` prefix is dropped. Links, junctions and subst drives are not resolved by Exile: a link can be pointed somewhere else after the program started, so a blocked program would look like an allowed one.

Tests: `r43_short_path_launch_reports_long_path`, `r43_strip_verbatim_prefix`.

### R34 addendum: no frozen window

The client gives up after 3 seconds when the service does not accept the connection, take a request, or reply, and reports "The Exile service does not answer". The service takes the process snapshot without the engine lock, so a pipe request never waits for a snapshot.

Tests: `r34_client_times_out_when_the_service_does_not_answer`, `r34_call_times_out_when_the_reply_never_comes`, `r34_pipe_client_times_out_when_the_service_does_not_answer`, `r34_snapshot_runs_outside_the_engine_lock`.

Addendum (22 Nov 2026): a Change that adds or replaces entries reads and hashes their files (the RT6W-03 backfill) without the engine lock. The service takes the lock briefly to check the change and copy the stored entries, reads the files with the lock free, then takes the lock again to apply. When the stored list changed meanwhile, the change is backfilled again (at most 3 times, then refused). So a large exe never stops the tick or the window reports.

Tests: `r34_backfill_hashes_outside_the_engine_lock`, `r34_backfill_revalidates_when_the_list_changed_meanwhile`, `r34_shared_backfill_refuses_an_unreadable_file`.

The window's redesign adds the rules below to R42 and R50. They weaken no lock rule.

### R53 Intention

A block can hold one optional line, "What will you do?", of at most 80 characters. `Schedule` keeps it as `intention` (absent in old files, so an old state still loads). Status shows it big during the block, and the block-started and app-blocked notices end with it. It has no effect on what is blocked.

Test: `focus_intention_rides_the_block_and_shows_on_status`.

### R54 Focus again

One button repeats the last real block that has started: the same list, the same length, the same breaks and the same intention. It is on Now (when no real block holds) and in the tray menu (23 Nov 2026: no longer on New block). It asks for the same confirm as Start block (R19).

Test: `focus_again_repeats_the_last_block_after_the_confirm`.

### R55 Start summary

Before Start, the page shows the end time big, the list, what else a block blocks (Chrome, Task Manager, the Settings app, from the settings), and for an allow list "Every other app closes" with the names of the open apps that will close. The confirm shows the same lines. A quick end time (12 PM, 5 PM, 9 PM, Tomorrow 9 AM) and a date and a time picker replace the typed date and time fields.

Tests: `focus_start_summary_names_what_else_closes`, `focus_quick_end_times_and_pickers`.

Addendum (22 Nov 2026): the confirm's also-blocked and will-close lines describe the schedule the pending change touches, never the New block page's picked list: "Start now" on a scheduled block names what THAT block's own list would close, and "+15 min" or "+1 hour" on a running block names nothing, because nothing new closes. Test: `r55_confirm_quotes_the_changed_schedule_not_the_pick_list`.

Addendum (22 Nov 2026): the open apps come from the ApplicationFrameHost-aware desktop window pids (`desktop_window_pids`, the set the service's own window rule uses), so an open Store (UWP) app is named too: its window belongs to ApplicationFrameHost, and the app inside the frame counts. Tests: `running_names_store_apps_the_frame_host_holds`, `running_rows` over `desktop_window_pids` (`ci-windows`).

### R56 Focus numbers

Settings shows (23 Nov 2026; before, Status) the focus time today, the focus time this week (from Monday, IST), and the blocks done this week. Focus time is the held time of real blocks that were not cancelled, without their breaks. There is no streak.

Test: `focus_stats_count_held_time_without_breaks`.

### R57 Status during a block

Now (the former Status) shows the block that holds now with a big countdown, "until 3:40 PM", the intention, and the break state. Recently blocked (on Settings since 23 Nov 2026) shows the app's name and a reason ("Not on Coding", "On Focus", "Chrome", "Settings lock"), not the full path, and leaves out parts of Windows the user never opened.

Tests: `focus_status_hero_countdown_and_break_words`, `focus_recently_blocked_names_the_reason`.

### R58 Tray and blocked card

On Windows the `--background` process keeps a tray icon. Its tooltip says the list and the time left. Its menu has Open Exile and Focus again (Focus again opens the window on the confirm). When the service blocks an app during a block, a small card shows over the other windows for about 4 seconds: "Chrome blocked", the time left and the intention, and one button, Back to work. The app-blocked notice setting turns the card off too.

Test: `focus_blocked_card_and_tray_words`.

### R59 No frozen window

No pipe call runs on the window's thread. The view-model lives on a worker thread; the window gets a snapshot after each action and each poll. Until the first answer the window says "Connecting"; while the service is down it says so and retries every 2 seconds.

Test: the `--screenshot` run (the scenes `connecting` and `service-down`).

## Added on 22 Nov 2026

These lines come from a review of the Windows service. They add rules. They do not remove one.

### R14 addendum: an app that keeps coming back

An app file that is closed and starts again with a new process (a helper its parent relaunches every second) is still closed every time. It gets at most one "Recently blocked" row and one app-blocked event per 60 seconds, so the service log line, the notice and the blocked card (R58) come at most once a minute for that file. Another app file has its own minute.

Test: `r14_relaunching_app_one_event_per_minute`.

### R33 addendum: the service keeps enforcing

- A failed status report to the SCM does not stop the tick. The service logs it, keeps enforcing, and reports again on the next tick. Only a stop ends the tick.
- The service log `service.log` in the data folder has an IST time stamp on each line. When it would pass 1 MB it moves to `service.log.1` (the older one goes), so the log takes at most about 2 MB. The time stamp reads the PC clock; it is a label only and nothing enforces with it (R25).
- A client that opens the pipe and closes it at once leaves no thread behind.

Tests: `r33_tick_loop_survives_a_failed_status_report`, `svclog_rotates_at_the_cap`, `svclog_lines_carry_the_stamp`, `r34_stop_watcher_released_on_drop`, `r34_clients_that_hang_up_leave_no_watchers`.

### R35 addendum: the key file

The service writes a new store key to a temp file, syncs it, gives it the SYSTEM-only DACL, and renames it over the key file. A power cut while the key is written leaves the old key file whole, so the saved state is not read as tampered.

Test: `r35_store_key_written_atomically`.

### R36 addendum: the UI gets the user's environment

The watchdog starts the UI with the logged-on user's own environment (`CreateEnvironmentBlock` for the user's token), not the service's SYSTEM environment, so `APPDATA`, `USERPROFILE` and `TEMP` are the user's. If that environment cannot be built, the UI still starts, and the failure is logged.

Test: `r36_ui_environment_is_the_users`.

## Out of scope for the first code drop

- A kernel driver.
- A block that survives booting another operating system.
- A long block on the owner's real account. See `docs/DECISIONS.md`.
