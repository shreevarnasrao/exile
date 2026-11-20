# How to use Lockdown

Lockdown stops apps from running for a time you choose. Once a block starts, nothing on this computer can end it early: not you, not Task Manager, not uninstalling. Read "What cannot be undone" before your first real block.

## Install

1. Run `Lockdown-Setup-<version>-unsigned.exe` and accept the Windows prompt. Windows can warn that the file is unsigned; press "More info", then "Run anyway".
2. The installer adds the Lockdown service, which does the blocking, and puts Lockdown in the Start menu.
3. Open Lockdown from the Start menu.

A portable zip also exists. It needs `install-service.cmd`, run as administrator once, before it can block.

### Linux

1. Install the package: `sudo apt install ./lockdown_<version>_amd64.deb`.
2. The package starts the `lockdownd` service, which does the blocking, and adds Lockdown to the app menu. The notifier starts with your desktop session.
3. Open Lockdown from the app menu, or run `lockdown`.

Without apt, use the AppImage: run it once with `--install-service` (it asks for your password) to install the service, then run it with no option to open Lockdown.

On Linux, Lockdown closes a blocked app (a system service cannot minimize your windows). **+ Add apps** lists the apps of your desktop's app menu. **Browse for a file…** opens your desktop's file picker; without a desktop session, type the app's path on the Lists page instead.

## Make a block

Lockdown opens on **New block**. One page holds everything, from top to bottom. The bar at the bottom says what the block will do and holds **Start block** and **Test mode**.

### 1. Lists and apps

A list is the set of apps a block works on.

- **Block these apps** (a block list): these apps cannot run during the block. Everything else runs.
- **Allow only these apps** (an allow list): only these apps run during the block. Everything else is closed. Windows itself keeps running.

The first time, the page asks for a name and the kind, then **Make the list**. Later, pick a list in the box at the top right of "1. Apps". **Edit lists** opens the Lists page, where you make, rename, delete, import and export lists.

To add apps, press **+ Add apps**. Lockdown shows the apps installed on this computer: the Start menu apps, the Store apps, and the apps that run now.

1. Type part of a name in the search box, for example `t3` or `steam`.
2. Tick each app you want. Apps already on the list show "On the list".
3. Press **Add**.

An app that is not in the list: press **Browse for a file…** and pick its `.exe`. On the Lists page you can also type a name (for example `notepad`) or a full path and press **Add**.

Lockdown remembers each app by its path, its file details and a fingerprint of the file. A renamed or moved copy of a blocked game is still blocked.

### 2. How long

- **For a time**: pick 5 min to 1 day, or type hours and minutes.
- **Until a date and time**: until a set moment.
- **Until restart**: until the computer restarts.

All times are India time (IST).

### 3. Breaks

Free time inside a block. A break never moves the end of the block.

- **No breaks**: the block holds from start to end.
- **Pomodoro**: a short break after every work span, for example 25 minutes of work and 5 minutes of break.
- **Allowance**: a number of free minutes you spend when you want, in pieces. During the block, open **Status** and press **Use allowance**. The minutes count down until you press **End allowance** or they run out. The apps on the list close again at once when the allowance stops.

### 4. Start

- **Start block** asks you to confirm, then starts the block. You cannot stop it.
- **Test mode** runs the same list for 5 to 10 minutes. You can end a test at any time from Status with **End test**. Use it to check a new list.

If the list has no apps, the page warns you first. An empty allow list means only Windows itself can run.

## Status

Status shows:

- **Active now**: each running block, its end time and the time left. A test block has a "Test" label and an **End test** button.
- **Allowance**: the free minutes left, and **Use allowance** or **End allowance**.
- **Scheduled**: blocks that start later.
- **Recently blocked**: the apps Lockdown closed. Rest the pointer on a row to see the app's full path.
- **Restart a frozen app**: during an allow-list block, restarts an allowed app that stopped answering.
- **Notices**: what happened, newest first, with the time.

The box at the bottom of the sidebar shows the state at a glance: **Not locked**, **Locked** or **Test running**.

## Schedules

A schedule starts a block by itself. Pick the list, the start date and time, the end, and a repeat (none, every day, or chosen weekdays, up to a last date). Breaks and allowance come from the New block page. One repeat lasts at most 24 hours.

A saved schedule cannot be removed. It counts as a block that is "scheduled", so the lock rules below apply from the moment you save it.

## Settings

Each setting is one row with a switch or a box on the right. A change works at once.

- **What happens to a blocked app**: Minimize hides its window; Close ends it.
- **Block Task Manager** and **Block the Settings app** while a block runs.
- **Protection**: Lockdown restarts itself and cannot be stopped.
- **Chrome**: Lockdown blocks Chrome during every block, except the Chrome installs you allow here.
- **Notifications**: a switch each for a block that starts, a block that ends, a break or allowance that starts, one that ends, and an app that is blocked. Turning a notice off does not weaken the block.
- **Use the 24-hour clock.**

While a block is active or scheduled, a change that makes Lockdown weaker waits until every block has ended. A change that makes it stricter works at once.

## What cannot be undone

While a block is active or scheduled:

- The block cannot be ended or made shorter.
- Lockdown cannot be closed, stopped or uninstalled.
- A list in use cannot lose apps (a block list) or gain apps (an allow list).
- Changing the PC clock does not help. Lockdown keeps its own trusted time.
- Restarting the computer does not help. The block continues after the restart, except an "Until restart" block, which ends there.

Only a test block can be ended early. When in doubt, use Test mode first, and keep real blocks short until you trust your lists.

## Uninstall

Use "Uninstall Lockdown" in the Start menu, or Windows Settings > Apps. On Linux, run `sudo apt remove lockdown`. When no block is active or scheduled, it removes Lockdown. Otherwise it refuses and says why; try again after the last block ends.

## When something looks wrong

- **"The Lockdown service does not answer"**: the window keeps working and retries every 2 seconds. If it stays, run the installer again.
- **An app is not blocked**: check that the list holds that app's real `.exe`. Some apps start a second program; add that one too. Recently blocked shows what Lockdown closed.
- **Trusted time is not OK**: right after a restart Lockdown waits for a trusted time. Blocks still hold while it waits.
