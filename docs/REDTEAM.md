# Lockdown red-team report

The attacker: a normal (not admin) user on their own computer who started a real block and wants to end it early, shorten it, or run a blocked app during it. An admin or root user can always stop or remove anything; that is out of scope.

The target: two passes in a row with no high and no medium finding, on Windows and on Linux. Reached in passes 8 and 9 (19 Nov 2026), and held in pass 10 (20 Nov 2026), which checked the features added after pass 9.

## Passes

| Pass | Windows | Linux | Fixed in |
|---|---|---|---|
| 1 to 7 | findings in each pass (pass 3: 3 high, 1 medium) | findings in each pass | RTF1 to RTF10 |
| 8 | clean | clean | (lows: ux-core) |
| 9 | clean | clean | (lows: ux-core) |
| 10 | clean (code review of the new features) | clean (same review) | (3 lows, kept) |

## What the passes found and how it was closed

- **Helpers and copies (pass 1).** Any exe placed next to an allowed app in a folder the user owns ran during an allow-list block; an allowed file could be swapped in place. Now an allow entry matches by path and SHA-256, and a program in a user-writable folder (any parent folder counts) is closed unless it is on the list.
- **Scripts (passes 1 to 5).** A blocked script could run through its interpreter, a renamed interpreter, the Linux program loader, an option before the script name, a renamed or hard-linked copy, a copy over 32 MiB, or an environment variable such as `BASH_ENV` or `PYTHONSTARTUP`. Now the service resolves the files each command line names (and those environment variables), and a block entry matches such a file by path, name or SHA-256; a file the size of a blocked entry is always hashed.
- **Hiding from the argument scan (passes 4 and 6).** Long or filler command lines could hide a blocked file on Windows. Now a scan that hits a size bound counts as blocked while a block list is active.
- **The control channel (passes 1, 7 and 9).** Idle or stalled clients could hold the connections. Now idle clients are dropped, the Linux socket has a 30 s write timeout, and the Windows pipe no longer waits on a client that never reads.
- **Missing files (pass 8, RT8L-01 and RT8W-02).** A block entry saved while its file was missing had no hash or size, so a renamed copy could run. Now the service refuses a new block entry it cannot read, and says why.
- **Time.** Changing the PC clock does not end a block: Lockdown keeps its own trusted time, and a block holds while the trusted time is unknown.

- **Allow lists and Windows background processes (21 Nov 2026, fixes 1 to 6).** An allow list closed Windows background processes (`SECOCL64.exe`, `DefenderSessionHelper.exe`, `msedgewebview2.exe`, "[System Process]") and logged closes of pid 0 and 4 that never happened. Now a windowless process in a protected folder is left alone under an allow list (SPEC R45 addendum), while a windowless helper of a blocked app is still blocked (R30), and a refused kill is not logged. The holes this closes and the ones it must not open:
  - Hard-coded `C:\Windows`: with Windows on another drive, a user could create `C:\Windows\explorer.exe` and have it exempt. The Windows folder now comes from Windows.
  - The windowless rule cannot be borrowed from a folder a user can write: AppData, Downloads, Desktop, another drive, `Windows\Temp`, `Windows\Tasks` and the other user-writable subfolders of the Windows folder stay enforced, and a path with `..` never counts. Script hosts (also renamed, by PE name or hash) and the admin and kill tools stay enforced, so `cmd`, PowerShell, Python, `taskkill`, `sc` and `rundll32` cannot run without a window.
  - Store apps: the version-free match only works inside the real `Program Files\WindowsApps`; a copy of the package layout under the user's profile does not match.
  - The client now times out after 3 s, and the service no longer holds the engine lock during a snapshot, so a slow snapshot cannot freeze the window.

## Known limits

These are design limits, written down in `docs/DECISIONS.md`. None lets a normal user end or skip a block that a correct list covers.

1. A patched copy of a blocked app (one byte changed, renamed) is a different program. A block list cannot catch it on Linux, and on Windows only while it keeps its file details. Allow lists are the strong mode.
2. Script text piped into a shell, or hidden from an allowed interpreter in another way (a file descriptor, `eval`, a module name, the interpreter's config file). To block scripts for certain, put the interpreter on the block list, or use an allow list.
3. Lockdown checks processes every 500 ms during a block. A process that starts and ends inside one check can finish. Closing this gap needs a kernel driver, which is out of scope.
4. On a computer with several local users, another user can read the status. While a block is active or scheduled, every user can only make things stricter.
5. While no block is active or scheduled, a normal user can stop the service; the SYSTEM task starts it again within a minute (RT5W-05, RT9W-02, RT9W-03).
6. A Windows hash is cached by path, size and change time; a file rewritten in place to the same size with its time set back keeps the old hash. Path and name checks still apply.
7. Lockdown needs 64-bit Windows 10 or later, installed under Program Files.
8. Under an allow list, a windowless program from a protected folder runs (R45 addendum, 21 Nov 2026). This covers a console tool from Program Files or System32 that is not a script host or an admin tool (its console window belongs to the console host), and a tray-only app in Program Files or WindowsApps until it shows a window. A user cannot put a new program in these folders without admin rights. A program installer that loosens the rights of its own Program Files folder makes that folder writable; Lockdown does not check this.
9. The Store app match (R43 addendum) covers the WindowsApps folder on the Windows drive only. A Store app moved to another drive needs its entry added again after an update.

## Pass 10: the features after pass 9

Scope: the allowance (Use allowance, End allowance), Test mode and End test, `lockdownctl uninstall-check` and the uninstaller, Recently blocked, the refusal of unreadable entries, and the new window (which only sends requests; the service judges every one).

Result: clean, no high and no medium finding (report: branch `rt10-redteam`, `redteam/RT10.md`).

- The allowance cannot give more than its minutes per block or per repeat: two clients, a service restart and a repeat boundary all go through one budget check, and a stop without trusted time counts the whole allowance as used.
- End test refuses any block that is not a test; no request stores a real block as a test.
- The uninstaller stops on any non-zero answer of the uninstall check, so it cannot remove Lockdown during a block.

Low findings, kept:

- RT10-01: "Restart a frozen app" takes the app name from the window. It only restarts an app the allow list already allows.
- RT10-02: Recently blocked keeps one row per process id, so a reused id replaces an older row. Display only.
- RT10-03: a clock step during a running allowance can count a little more time as used. It never gives time back.
