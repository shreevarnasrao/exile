# Lockdown UX scores

Target: 8 of 10 or more. Reached in round 2; round 4 (the new window) reached 9 of 10.

| Round | Score | Screenshots |
|---|---|---|
| 0 | 4 of 10 | `code/docs/screens/round-0/` |
| 1 | 7 of 10 | `code/docs/screens/round-1/` |
| 2 | 8 of 10 | `code/docs/screens/round-2/` |
| 3 | 8 of 10 | `code/docs/screens/round-3/` |
| 4 | 9 of 10 | `code/docs/screens/round-4/` |

## Round 0: 4 of 10

Every feature was there. Start now took 3 clicks. The problems:

1. Near-black text on a near-black background.
2. Requirement ids in the user text ("Start (R21)").
3. Tab buttons grew to a third of the window; the selected tab did not look selected.
4. The Start tab had an unlabelled minutes field and did not show what Start now would do.
5. A new schedule took its start, end and breaks from other tabs.
6. Rows 80 px tall; a large empty area on the Lists tab.
7. The Lists tab did not say if a list was an allow list or a block list.
8. The Status tab repeated names and showed no end time.
9. "Apps frozen by an allow list" was unclear.
10. The Settings tab was cut off (no scroll).

## Round 1: 7 of 10

All round 0 issues fixed. Left for round 2:

1. A new schedule had no end of its own; the repeat's last date had no label.
2. Schedule table columns did not line up.
3. Dates were long ISO text.
4. Start now and Test mode looked the same.
5. Mixed text sizes on the Status tab.
6. "Add recent app" used the path field instead of the recent apps.
7. Small Settings text and layout issues.

## Round 2: 8 of 10

All round 1 issues fixed: a schedule has its own end, aligned columns, friendly dates ("Today 4:58 AM") with "Times are IST" once per tab, Start now is the main button, one text scale, a recent-apps picker. Left for round 3:

1. Regression: Start now could only last N minutes ("Until restart" and "Ends at" were gone).
2. "3 h 0 min left" and "Time OK" wording.
3. "IST" repeated in the Start summary.

## Round 3: 8 of 10

All round 2 issues fixed. Start now has every end again: Lasts, Ends at, Until restart. The lead also found and fixed a bug: on Windows an Until-restart block was stored with an empty boot id and counted as ended; the service now fills the boot id.

Small items left, not blocking the target:

- The Start and Duration tabs have empty space below the form.
- The Duration "End" box is wider than the other fields.

## Round 4: 9 of 10

A new window, click-tested on the Windows laptop at 125% scale with a real 5-minute block and a 1-minute allowance (20 Nov 2026). The tabs became a sidebar with the four steps of a block (Lists, Duration, Breaks, Start), each page has one job, and a footer button goes to the next step. Dark and light themes share one set of color tokens and one indigo accent.

Fixed in this round:

1. Clicks on the custom controls only gave focus; now they act.
2. The window was taller than a 125% screen; it is 600 px tall now.
3. Start and Test mode gave no feedback; both now open Status, and a refused start says why.
4. The sidebar said "Not locked" during a test; it says "Test running".
5. Notifications were named "Windows PowerShell"; they are named "Lockdown" with the padlock.
6. Recently blocked showed one row per process with long paths; it shows one row per app, the path on hover.
7. Notices repeated the same line; a repeat counts up on one row, with the time.
8. Start opened on the first list; it opens on the list and breaks the newest block used.
9. Long grey hints cut to one line each; "1 free minutes" and "SystemSettings" fixed.

Left, not blocking:

- Duration and Breaks still have empty space below the choices on a tall window.
- The sidebar order (Settings first) follows R42 and Micromanager; a Status-first order would suit daily use better.
