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

Press **New block** on Now. The page shows the list (its name and how many apps; edit the apps on **Lists**) and the length: **30 min**, **1 h**, **2 h**, **4 h** or **Ends at…**. **More options** opens the rest: 15 min, 8 h, an exact length, the breaks, what you will do, and **Test mode**. The bar at the bottom says what the block will do and holds **Start block**. With no list yet, Lockdown opens on New block and helps you make the first list.

### Focus again

**Focus again** repeats your last block: the same list, the same length, the same breaks and the same "What will you do?" line. It still asks you to confirm. You find it on Now when nothing is locked, and in the tray menu.

### 1. Lists and apps

A list is the set of apps a block works on.

- **Block these apps** (a block list): these apps cannot run during the block. Everything else runs.
- **Allow only these apps** (an allow list): only these apps run during the block. Every other app closes. Windows itself keeps running.

The first time, the page asks for a name and the kind, then **Make the list**. Later, pick a list in the **List** box. **Edit lists** opens the Lists page, where you make, rename, delete, import and export lists.

To add apps, press **Add apps**. Lockdown shows the apps installed on this computer: the Start menu apps, the Store apps, and the apps that run now.

1. Type part of a name in the search box, for example `t3` or `steam`.
2. Tick each app you want. Apps already on the list show "On the list".
3. Press **Add**.

An app that is not in the list: press **Browse…** and pick its `.exe`. On the Lists page you can also type a name (for example `notepad`) or a full path and press **Add**.

Lockdown remembers each app by its path, its file details and a fingerprint of the file. A renamed or moved copy of a blocked game is still blocked.

### 2. How long

- **For a time**: pick 15 min to 8 h, or type hours and minutes under "Or exactly".
- **At a time**: pick a quick end (12 PM, 5 PM, 9 PM, Tomorrow 9 AM), or press the date and the time buttons to pick them.

All times are India time (IST).

### 3. Breaks

Free time inside a block. A break never moves the end of the block.

- **None**: the block holds from start to end.
- **Pomodoro**: a short break after every work span, for example 25 minutes of work and 5 minutes of break.
- **Allowance**: a number of free minutes you spend when you want, in pieces. It is at most 1 free minute for every 3 locked ones: a 4-hour block allows up to 60 minutes. During the block, open **Now** and press **Use allowance**. The minutes count down until you press **End allowance** or they run out. The apps on the list close again at once when the allowance stops.

### 4. What will you do?

Optional. Type one line, for example "Finish the report". Now shows it big during the block, and the notices end with it. It changes nothing about what is blocked.

### 5. Start

The bar at the bottom tells you, before you press anything:

- the end time, big;
- the list, its length and its breaks;
- what else is blocked, from your settings: Chrome, Settings, Task Manager;
- for an allow list, "Every other app closes", with the names of the apps open now that will close. Save your work in them first.

- **Start block** asks you to confirm, then starts the block. You cannot stop it.
- **Test mode** runs the same list for 5 to 10 minutes. You can end a test at any time from Now with **End test**. Use it to check a new list.

If the list has no apps, the page warns you first. An empty allow list means only Windows itself can run.

## Now

The window opens on **Now**. It shows only what holds now and what comes next. During a block it shows at the top:

- the time left, big, counting down, and "until 3:40 PM";
- what you said you would do;
- the break state: "Next break in 12 min", or "Break: back to work in 3 min";
- **+15 min** and **+1 hour**, which make the block longer (never shorter), and **New block**.

Then:

- **Also active**: other blocks that run at the same time.
- **Allowance**: the free minutes left, and **Use allowance** or **End allowance**.
- **Upcoming**: blocks that start later, with **Start now** and **+15 min** where a block allows them.

With no block, Now says "No block is running" and offers **Focus again** and **New block**.

**Settings** holds the past and the checks: **Focus today**, **This week** and **Blocks done this week**; **Recently blocked** (the apps Lockdown closed, with why: "Not on Coding", "On Games", "Chrome" or "Settings lock"); **Restart a frozen app** (during an allow-list block); **Health** with **Run check**; and **Notices**, newest first.

The bottom of the sidebar shows the state at a glance: **Not locked**, **Locked** or **Test running**, with the end time.

### The tray and the blocked card (Windows)

The Lockdown icon in the tray shows the time left when you rest the pointer on it. Click it, or pick **Open Lockdown**, to open the window. **Focus again** opens the window on the confirm of your last block.

When Lockdown blocks an app during a block, a small card shows at the bottom right for about 4 seconds, for example "Chrome blocked · 22 min left · Finish the report". **Back to work** closes it. The "When an app is blocked" switch in Settings turns the card off.

### Keyboard

Every page works with the keyboard alone. **Tab** moves between controls, and a white ring shows where you are. **Enter** or **Space** presses a button or a switch. **Esc** closes a dialog or a picker. Arrow keys move in a list box.

## Schedules

A schedule starts a block by itself. Pick the list, the start date and time, the end, and a repeat (none, every day, or chosen weekdays, up to a last date). Set the breaks on the same page: **None**, **Pomodoro** or **Allowance**. One repeat lasts at most 24 hours. A block always ends at a fixed time; there is no "until restart". When you save a schedule for later, the confirm closes nothing now; the apps close when it starts.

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
- Restarting the computer does not help. The block continues after the restart.

Only a test block can be ended early. When in doubt, use Test mode first, and keep real blocks short until you trust your lists.

## Uninstall

Use "Uninstall Lockdown" in the Start menu, or Windows Settings > Apps. On Linux, run `sudo apt remove lockdown`. When no block is active or scheduled, it removes Lockdown. Otherwise it refuses and says why; try again after the last block ends.

## When something looks wrong

- **"Connecting to the Lockdown service…"**: the window waits for the first answer. It stays usable.
- **"The Lockdown service is not running"**: the window keeps working and retries every 2 seconds. If it stays, run the installer again.
- **An app is not blocked**: check that the list holds that app's real `.exe`. Some apps start a second program; add that one too. Recently blocked shows what Lockdown closed.
- **Trusted time is not OK**: right after a restart Lockdown waits for a trusted time. Blocks still hold while it waits.
