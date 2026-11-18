# Plan

The lead reviews every diff and merges into `dev`. Workers are GLM-5.3 Flash, at most 15 at once. One task, one branch, one worktree in `.wt/<branch>`. Each worktree has its full task text in `TASK.txt` (not committed).

| Task | Branch | Files | Requirements | Depends on |
| --- | --- | --- | --- | --- |
| T03 | t03-lists | core `lists.rs` | R5, R6, R15 | none |
| T04 | t04-matching | core `matching.rs` | R30, R43 | none |
| T05 | t05-chrome | core `chrome.rs` | R29, R44 | none |
| T06 | t06-exempt | core `exempt.rs` | R10, R11, R45 | none |
| T07 | t07-schedule | core `schedule.rs`, `ist.rs` | R7, R8, R9, R13, R16, R25, R31, R46 | none |
| T10 | t10-time | core `time.rs` | R23, R24, R26 | none |
| T11 | t11-state | core `state.rs` | R35 | none |
| T13 | t13-win-procs | service `platform/windows/procs.rs` | R12, R30, R44 | none |
| T14 | t14-linux-procs | service `platform/linux/procs.rs` | R12, R30, R39 | none |
| T15 | t15-client | `lockdown-client`, `lockdown-ctl` | R34 | none |
| T16 | t16-ui-shell | `lockdown-ui` | R13, R19, R42, R50 | none |
| T17 | t17-fixture | `ld-fixture` | test support | none |
| T18 | t18-ci-linux | `scripts/ci-linux.sh` | R40, R48 | none |
| T08 | t08-policy | core `policy.rs` | R1, R2, R10, R11, R12, R17, R26, R28, R29 | T04 T05 T06 T07 |
| T09 | t09-lock | core `lock.rs` | R14, R18, R20, R21, R22, R28, R31 | T07 |
| T12 | t12-timesrc | service `timesrc.rs` | R23 | T10 |
| T19 | t19-engine | service `engine.rs`, `store.rs`, `server.rs` | R24 to R27, R35, R37 | T08 T09 T11 |
| T20 | t20-win-service | Windows service, pipe server, watchdog | R33, R34, R36 | T13 T19 |
| T21 | t21-linux-service | Linux service, socket, systemd unit | R36, R39 | T14 T19 |
| T22 | t22-ci-windows | `scripts/ci-windows.ps1` | R48 | T20 |
| T23 | t23-e2e | Windows and Linux end-to-end suites | R1, R2, R12, R22, R25, R27, R29, R30, R31, R37 | T17 T20 T21 |
| T24 | t24-packages | `packaging/` | R49 | T16 T20 T21 |

The lead writes `docs/linux-port.md`, `docs/REDTEAM.md`, `docs/UX-SCORES.md`, and `docs/USER-GUIDE.md`.

## Worker rules

1. Change only the files the task names.
2. Never build or test on Omen. Commit, then run `scripts/vm-run.sh <branch> <cmd>` (Linux VMs) or `scripts/win-run.sh <branch> '<cmd>'` (laptop).
3. Test names start with the requirement id, for example `r07_timer_ends_at_chosen_time`.
4. No new dependency unless the task names it. No `unsafe` outside OS code. No `unwrap()` on outside input.
5. No merge, rebase, force-push, or `git stash`. Never touch `main` or `dev`.
6. Lock tests on the laptop use only a debug build with the test scope and blocks of at most 5 minutes (R41, R47).

## Takeover rule

Owner rule (19 Nov 2026): a task goes to GLM-5.3 Flash. After 2 failed Flash attempts (the second with the lead's written feedback), it goes to GLM-5.3. If GLM-5.3 also fails, or a worker is stuck for more than 30 minutes, the lead takes it over. Each takeover is logged in `docs/PROGRESS.md` with the reason. A provider stop with no work done is restarted and does not count as an attempt.

## Review checklist (lead, every diff)

- The diff touches only the task's files.
- Each acceptance test exists, has its requirement id, and passes when the lead reruns it.
- A new code path that ends, skips, or weakens a block has a lock test.
- No PC clock (`SystemTime::now`) in the service or core outside display code.
- Every bug fix comes with a test that failed before it (R52).
