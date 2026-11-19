# Progress

## Step 3 of 6 in progress: wave 1 build (19 Nov 2026)

Lead from 19 Nov 2026: Claude Opus 5.5 (the thread moved from Grok 4.7). Workers: GLM-5.3 Flash through Mistral Vibe, 13 running, limit 15.

Done by the lead:

- Spec R42 to R52 added (five tabs, app matching, Chrome detection, system exemption, repeat end, test scope, CI, packages, UX targets, documents, regression tests). No requirement was removed.
- Decisions added to `docs/DECISIONS.md`: laptop is the Windows test machine; lock tests scoped to fixture folders; stricter edits allowed; repeats need a last date; helper grouping only in private folders; children are not allowed by parent; fixed system exemption list.
- Cargo workspace skeleton: `lockdown-core`, `lockdown-service` (`lockdownd`), `lockdown-client`, `lockdown-ctl` (`lockdownctl`), `lockdown-ui` (`lockdown`), `ld-fixture`. Core types and every module signature are the contract for the workers. The skeleton builds on `instabox5` and on `shreevarna`.
- Runners: `scripts/vm-run.sh` (Linux VMs `instabox2` to `instabox7`) and `scripts/win-run.sh` (laptop, key `win_build`). Omen builds nothing.

Wave 1 tasks (one branch and worktree each): T03 lists, T04 matching, T05 chrome, T06 exempt, T07 schedule and IST, T10 time, T11 state, T13 Windows processes, T14 Linux processes, T15 client and lockdownctl, T16 UI shell, T17 fixture, T18 ci-linux.

`docs/PLAN.md` and `docs/linux-port.md` are written. The full task text lives in each worktree's `TASK.txt`.

Merged into `dev`: T03 lists, T11 state, T18 ci-linux. The lead formatted the skeleton and allowed the unused `Platform` trait until T19.

`scripts/ci-linux.sh dev` at `74609db` on an InstaBox VM: fmt ok, clippy ok, test ok, release build ok, r40 ok. Last line: `PASS 4 tests`.

Merged next: T10 time (plus two lead regression fixes: non-ASCII `Date` header, NTP era 2036), T04 matching, T05 chrome, T06 exempt, T07 schedule. At `cd7cf04` on a VM: fmt ok, clippy ok, 24 core tests pass, 0 fail. Wave 2 started: T08 policy, T09 lock, T12 timesrc.

Merged next: T14 Linux processes (lead fix: never signal pid 0, 1, or a negative pid), T09 lock (lead fix: stricter-only list edits compare whole entries, not only paths), T13 Windows processes (lead fix: an unknown session counted as session 0, which is exempt: fail open; now counts as a user session), T12 time sources, T08 policy (lead added the missing r26 test). At this point: 42 core tests pass on the VM; clippy is clean on the VM (Rust 1.99) and on the laptop (Rust 1.100).

Wave 3 started: T19 engine, T20A Windows pipe, T21A Linux socket, T22 ci-windows.

Merged next: T15 client and lockdownctl, T21A Linux socket, T20A Windows pipe, T22 Windows CI. Lead fixes: NTP on Windows failed because the first DNS answer was IPv6 (now IPv4 first, and replies only from the server asked); Windows CI dropped a bare `--`, never counted tests, and its escape check needed both encodings to fail.

`scripts/ci-windows.sh dev` on `shreevarna`: fmt ok, clippy ok, dev-escape tests ok, release build ok, r40 ok; workspace tests 87 passed, 1 failed once (flaky; 3 reruns with 0 failures; suspect the live time test). `scripts/vm-run.sh` on the VM: 74 passed, 0 failed.

Owner rule (19 Nov 2026): GLM-5.3 Flash first, GLM-5.3 after 2 failed attempts, then the lead.

Restarts: T05, T06, and T14 ended after about 20 seconds with no work (a Vibe provider stop, not a test failure). They were restarted; this does not count as an attempt.

## Step 2 of 6 done: the spec is frozen

The spec is `docs/SPEC.md`. The shape is `docs/ARCHITECTURE.md`. Both are on `dev`.

What works: R1 through R41 each have a test name. The lock, the clock, and Chrome are specified.

Not done: `docs/PLAN.md`, then worker tasks. No product code yet.

Nothing was copied onto `shreevarna` in this step.

## Step 1 of 6: understand Micromanager

Done as a draft on 17 Nov 2026. The note is `docs/micromanager-behavior.md`.

What works: REA `inspect_managed_artifact`, `inspect_managed_members`, and `inspect_managed_native_boundaries` ran on the installed exe and on `CTMHelper.exe`. REA `analyze_javascript_application` ran on the shipped `web` folder. Registry names were read while `locked` was `false`. No block was started.

Not done: live timer, sleep, and reboot checks. Those wait until a debug build exists.

No product code yet. Workers have not started.

## 19 Nov 2026, after T19

- T19 merged with two lead fixes (resume resync, client fixture). `dev` passes on the VM: 95 tests, 0 failed, clippy clean.
- T20B (Windows service) and T21B (Linux service) started on GLM-5.3 Flash.
- T16 (UI) and T17 (fixture) are still running.
- Decisions added: the UI shows notices; the Windows installer is built with NSIS on a VM.
- T24 (packages) is written and starts after T20B and T21B are merged.
- 18 merged worktrees removed.

## 19 Nov 2026, T21B and T16 merged

- T21B (Linux service) merged. Lead fix: cargo fmt. 51 service tests pass on the VM, including r37_enforce_without_ui and r22_locked_actions_fail. The branch builds on Windows.
- T16 (UI shell) merged. Lead fix: the fake backend lacked the new `tampered` field. Workspace gate on `dev`: fmt, clippy and tests pass.
- T16B started: repeat picker (R46), notices (R14), background mode, banners, restart app (R32), Chrome setting, screenshots.

## UX round 0 (19 Nov 2026, after T16B): 4 of 10

These scores move to `docs/UX-SCORES.md` when that file can be made. The markdown guard blocks new files until the owner says "markdown" again. Screenshots: `docs/screens/round-0/`.

What works: every feature is there. Start now takes 3 clicks (pick a list, Start now, Yes). The repeat picker has a last date. The dialog text is exact.

Issues, most important first:

1. Text is near-black on a near-black background. Most labels cannot be read.
2. User text shows requirement ids, for example "Start (R21)" and "(R3, R4)".
3. The tab buttons grow to a third of the window on some tabs. The selected tab does not look selected.
4. The Start tab has a minutes field with no label. It says the end and the breaks come from other tabs, so a user cannot see what Start now will do.
5. A new schedule takes its start, end and breaks from the Duration and Breaks tabs, so its own tab shows only the repeat.
6. Rows are 80 px tall with empty space. The Lists tab has a large empty area.
7. The Lists tab does not say whether the chosen list is an allow list or a block list. The checkboxes do not say what they mean.
8. The Status tab repeats names ("Focus, Focus, Only these") and shows no end time or time left.
9. "Apps frozen by an allow list" is unclear.
10. The Settings tab is cut off at the bottom (no scroll).

## UX round 1 (19 Nov 2026): 7 of 10

Screenshots: `docs/screens/round-1/`. Round 0's 11 issues are fixed: readable theme colors, no requirement ids, a fixed tab row, labelled fields, summary lines, the schedule table, compact rows, list kinds, live block rows with time left, clear restart text, Settings sections that scroll.

Issues for round 2, most important first:

1. A new schedule has no end of its own ("no end on the Duration tab yet"), and its summary says "to no end". The repeat's last date field has no label.
2. The schedule table columns do not line up when a row has a long repeat text.
3. Dates are long ISO text ("2026-11-19 4:58 AM"). Friendlier: "Today 4:58 AM", "Thu 19 Nov, 4:58 AM"; say IST once per tab.
4. Start now and Test mode look the same; Start now should be the main (accent) button.
5. Text sizes are mixed on the Status tab (12 px and 14 px); "Notices" heading differs from the other headings.
6. Lists: "Add recent app" uses the path field; it should pick from the recent apps.
7. Settings: "When a blocked app starts" repeats its own label; an empty gap in the Chrome section.

## 19 Nov 2026, services green on both systems

- T20B (Windows service) and T17 (fixture) merged. Lead fixes, each with a test: uninstall fails closed when the service does not answer (kill-then-uninstall step in r22); admins and users may start the service, and `ensure` reports access denied; a dev-escape service always scopes to the fixture folder (the SCM gave it no env, so it had no scope); a service log in the data dir; r33 no longer races the tick. Laptop: r22, r33, r36 pass and leave nothing behind.
- Full CI on `dev`: Windows 156 tests and Linux 108 tests pass; release build and the r40 string check pass. Sizes: lockdownd.exe 1644 KB, lockdown.exe 8830 KB, lockdownctl.exe 282 KB.
- `vm-run.sh` and `win-run.sh` now drop branch checkouts unused for 2 days (a full VM disk stopped a run).
- Running: T24 packages, UX round 2, T23 end-to-end tests.

## 19 Nov 2026, packages and first performance numbers

- T23 (end-to-end) merged: Linux 8 and Windows 7 tests pass against the real service. Not proven: Minimize of a windowed app (SSH has no desktop), and a renamed real Chrome (needs a real Chrome binary).
- T24 (packages) merged. Built: Lockdown-Setup-0.1.0-unsigned.exe (4.8 MB), Lockdown-0.1.0-portable-unsigned.zip (6.0 MB), lockdown_0.1.0_amd64.deb (6.0 MB), Lockdown-0.1.0-x86_64.AppImage (8.5 MB). package-check passes on a VM: removal is refused while a block runs.
- Windows installer on the laptop: silent install, service running, CLI status works, watchdog task and UI autostart set; silent uninstall removes the service, files, data, Run value and tasks. No block was started.
- R38 on Windows (release, no block): service 11.3 MB working set; background UI 9.5 MB; together 21 MB (target under 80 MB). The open window uses 133 MB in session 0 (over the target; to measure again on a real desktop and reduce). Service idle CPU: 3.8 % of one core, 0.3 % of the machine (12 cores); task P1 reduces idle snapshots.
- CI on `dev` after T23: Windows 158 and Linux 110 tests pass.

## UX round 2 (19 Nov 2026): 8 of 10

Screenshots: `docs/screens/round-2/`. The 7 round-1 issues are fixed: a schedule has its own end, aligned table columns, friendly dates with "Times are IST" once per tab, Start now as the primary button, one text scale, a recent-apps picker, clearer Settings. `dev` after the merge: 112 tests, clippy and fmt clean.

Issues for round 3:

1. Regression: the Duration tab is now only text, so Start now can only last N minutes. "Until restart" and "Ends at" for Start now are gone (they were in the Duration tab). Fix: the Start tab gets the same Ends row as a new schedule (Lasts, Ends at, Until restart); the Duration tab keeps the default length that fills both forms.
2. "3 h 0 min left" should read "3 h left"; "Time OK" should read "Trusted time is OK".
3. The Start summary says "IST" again under "Times are IST".

## UX round 3 (19 Nov 2026): 8 of 10

Screenshots: `docs/screens/round-3/`. Start now again has every end: Lasts, Ends at, and Until restart. The Duration tab holds the default length and end for both forms. Time left reads "3 h left". The Start summary no longer repeats "IST". `dev` after the merge: 128 tests, clippy and fmt clean.

Found in this round and fixed by the lead: the Windows UI cannot read the boot id, so its Until-restart block was stored with an empty id and counted as already ended. The service now fills the boot id of every Until-restart schedule (test `r08_until_restart_gets_service_boot_id`).

Small items left (not blocking the target): the Start and Duration tabs have empty space below the form; the Duration "End" box is wider than the other fields.

Also after RTF1: the Linux end-to-end r30 test now expects a second exe in a user-writable folder to be closed (the RT1-01 decision). Linux CI: 186 tests pass.

## 19 Nov 2026, red-team pass 1 fixes merged

- RTF1 (matching) and RTF2 (platform) merged. Fixed: RT1-01 (helpers in user-writable folders), RT1-02 (scripts through their host, Linux live), RT1-04 (stale hash cache), RT1-06 (deleted exe), RT1-07 (idle IPC clients), RT1-11 (Windows allow ignores the hash). RT1-03, RT1-05, RT1-08, RT1-09, RT1-10 are known limits in DECISIONS.md.
- Windows: the pipe dropped a healthy client when a read or write finished at once (found and fixed in RTF2).
- The end-to-end r30 tests (both systems) now expect a second exe in a user-writable folder to be closed.
- `dev`: Linux CI 199 tests, Windows CI 186 tests, Windows service and end-to-end tests 10 of 10; the laptop is left clean.
- Running: RTF3 (Windows command lines for the script rule; every parent folder counts for "user-writable").

## 19 Nov 2026, red-team pass 3 and UI memory

- RTF3 (parent-folder walk) and RTF4 (the Linux loader and renamed interpreters are script hosts) merged. CI on dev: Linux 205 passed, Windows 192 passed; Windows service and e2e tests 7 + 3 passed, laptop left clean.
- Red-team pass 3: NOT CLEAN (3 high, 1 medium, all around the script rule). RTF5 replaces the rule: block entries also match files named on any command line (decision in DECISIONS.md). The two-clean-passes count starts again after RTF5.
- P2 merged: the UI draws with Slint's software renderer, and the OpenGL renderer is out of the build. Release on the Windows laptop: window 21.7 MB working set (was 68-74 MB), background UI 10 MB, lockdown.exe 8.6 MB (was 9.1 MB), CPU to open the window 31-94 ms (was about 300 ms). Service 11.3 MB + background UI 10 MB + window 21.7 MB = 43 MB (target under 80 MB).
- Test fix: Linux tests that copy and start an app retry "Text file busy" (a race between test threads).
- vm-run.sh removes other branch checkouts when a VM has under 5 GiB free (instabox7 ran out of disk).
- R38 measured again (19 Nov, installer from dev 08d00a2, no block, Windows laptop, SSH session): service idle CPU 0.83 % of one core over 120 s (0.07 % of the 12-core machine; was 3.8 % of one core before P1), service 19.2 MB working set, window 27 MB. UI start: the first start of a new exe takes 3.0-3.4 s, every later start 12-20 ms. The first start is most likely the antivirus scan of a new unsigned exe (not proved); signing should remove it. Installer and uninstaller both exit 0; uninstall leaves no service, folder, data or scheduled task.
