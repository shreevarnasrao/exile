# Mastbound

Mastbound is a free, open source focus app for Windows and Linux. You make a list of the apps that you need. You set a time. Until that time, Mastbound closes or minimizes every other app.

In the old Greek story, Odysseus told his crew to tie him to the mast of his ship. He knew that he would later ask them to untie him. Mastbound does the same for your computer time: you decide once, and you cannot change your mind.

> **The program files have a different name.** In this version, the window, the service, and the files have the name **Lockdown**. Mastbound is the name of the project.

## Warning: read this before you install

> [!CAUTION]
> **You cannot uninstall this software.** It refuses to stop and refuses to uninstall, at all times. This is true also when no block runs.

- **A block cannot stop early.** You cannot make a real block shorter. A restart does not end it. A clock change does not end it.
- **You can lose unsaved work.** Mastbound can close an app and not ask you to save.
- **The service has full control.** It runs as SYSTEM on Windows and as root on Linux. On Windows, it also starts in Safe Mode.
- **No removal procedure exists.** An administrator can force any program off a computer, but this project gives no steps and no support for that. You may have to install the operating system again.
- **Linux support is experimental.** A block can close parts of your desktop. Read [Linux limits](#linux-limits) first.

Install Mastbound only if you accept all of these points. Make a backup first.

Do **not** install it on:

- a computer that you do not own, unless the owner agrees
- a computer that other people use, unless they agree
- a computer for medical, safety, emergency, or server work
- your only computer, if you could need a blocked app in an emergency

## What it does

| Function | Description |
| --- | --- |
| One allow list | Only the apps on your list run. The parts of the system that Mastbound protects also run. |
| Timed blocks | A block runs for a set time, or until a set time. |
| Schedules | A block can start by itself, one time or many times. |
| Breaks | Use Pomodoro breaks, or a small number of free minutes. |
| Test mode | Try your list for 5 to 10 minutes. You can stop a test. |
| Trusted time | Mastbound gets the time from the internet, not from your clock. |
| Chrome control | Chrome stays blocked until you allow it in **Settings**. |
| Command line | `lockdownctl` controls the service from a script. |

Mastbound does not block websites. It controls apps only.

## Requirements

| | Windows | Linux |
| --- | --- | --- |
| System | 64-bit Windows 10 or later | 64-bit Intel or AMD (x86_64), with systemd and glibc 2.39 or later |
| Rights to install | Administrator | root (through `sudo` or `pkexec`) |
| Also needed | [Visual C++ Redistributable, x64](https://aka.ms/vs/17/release/vc_redist.x64.exe) | A graphical desktop |
| Network | Internet, for the trusted time | Internet, for the trusted time |

macOS, Android, and ARM computers are not supported.

## Download

Get the files from the [Releases page](https://github.com/shreevarnasrao/mastbound/releases). If the page has no release, [build from source](#build-from-source).

| Your system | File |
| --- | --- |
| Windows, with the installer | `Lockdown-Setup-<version>-unsigned.exe` |
| Windows, without the installer | `Lockdown-<version>-portable-unsigned.zip` |
| Ubuntu, Debian, Linux Mint, Pop!_OS | `lockdown_<version>_amd64.deb` |
| Fedora, Arch, openSUSE, and others | `Lockdown-<version>-x86_64.AppImage` |

In the commands below, replace `<version>` with the version that you downloaded.

## Install on Windows

1. Install the Visual C++ Redistributable.
2. Save your work and close your apps.
3. Run `Lockdown-Setup-<version>-unsigned.exe`.
4. If Windows shows a SmartScreen warning, read the note below.
5. If you trust the file, select **More info**, then **Run anyway**.
6. Accept the administrator prompt.
7. Complete the installer.
8. Open **Lockdown** from the Start menu.

**Why does Windows warn you?** The files have no paid digital signature, so Windows cannot identify the publisher. Download the files only from this project. If **Smart App Control** is on, it can stop the app. On some versions of Windows, you must reset Windows to turn Smart App Control on again. Think about that before you turn it off.

### Portable zip

1. Create the folder `C:\Program Files\Lockdown`. The service installs only from this folder.
2. Extract the zip file into that folder.
3. Right-click `install-service.cmd`.
4. Select **Run as administrator**.
5. Open `lockdown.exe`.

The portable service has the same limits. You cannot uninstall it.

## Install on Linux

Find your distribution in this table.

| Distribution | Method |
| --- | --- |
| Ubuntu 24.04 or later, Linux Mint 22 or later, Pop!_OS 24.04 or later, Debian 13 or later | `.deb` package |
| Fedora 40 or later, Arch Linux, Manjaro, openSUSE Tumbleweed | AppImage, not tested |
| Other systems with systemd and glibc 2.39 or later | AppImage, not tested |
| Older systems (for example Ubuntu 22.04 or Debian 12) | [Build from source](#build-from-source), not tested |
| Alpine, Void, Devuan, Artix, NixOS, Fedora Silverblue, WSL | Not supported |

To see your glibc version, run `ldd --version`.

### Debian package

1. Go to the download folder.

   ```sh
   cd ~/Downloads
   ```

2. Install the package.

   ```sh
   sudo apt install ./lockdown_<version>_amd64.deb
   ```

3. Make sure that the service runs.

   ```sh
   systemctl status lockdownd
   ```

4. Open **Lockdown** from the app menu, or run `lockdown`.

### AppImage

1. Install the libraries that the window needs.

   ```sh
   # Fedora
   sudo dnf install fontconfig libxkbcommon libxkbcommon-x11 libX11-xcb libXcursor libXi

   # Arch Linux and Manjaro
   sudo pacman -S fontconfig libxkbcommon libxkbcommon-x11 libx11 libxcursor libxi

   # openSUSE
   sudo zypper install fontconfig libxkbcommon0 libxkbcommon-x11-0 libX11-xcb1 libXcursor1 libXi6
   ```

2. Make the file executable.

   ```sh
   chmod +x Lockdown-<version>-x86_64.AppImage
   ```

3. Install the service. You must do this one time.

   ```sh
   APPIMAGE_EXTRACT_AND_RUN=1 ./Lockdown-<version>-x86_64.AppImage --install-service
   ```

4. Open the window.

   ```sh
   APPIMAGE_EXTRACT_AND_RUN=1 ./Lockdown-<version>-x86_64.AppImage
   ```

Step 3 also adds a service that you cannot uninstall from the app.

### Linux limits

- **Your desktop can close.** During a block, the service closes each program of your user that is not on your list and not protected. Protected programs include some parts of GNOME, KDE Plasma, and Xfce. Parts of these desktops, and all of Cinnamon, MATE, Sway, or Hyprland, can close. Your session can end.
- **The Mastbound window can close.** The block continues without the window. To keep the window open, add `/usr/bin/lockdown` to your list.
- **Terminals close.** Add your terminal and your shell (for example `/usr/bin/bash`) if you need them.
- **Minimize does not work.** Linux always closes a blocked app. The service sends `SIGKILL`, so the app cannot save your work.
- **The tray icon does not exist.** It is on Windows only.
- **A user with `sudo` can stop the service.**

Always use **Test mode** before your first real block on Linux. If your session ends, sign in again after 10 minutes.

## Operate

### Make your list

1. Open the app. The first time, it opens on **New block**.
2. Type a name.
3. Select **Make the list**.
4. Select **Add apps**.
5. Select each app that you need.
6. Select **Add**.

If an app is not in the picker, select its program file with **Browse**.

You have one list. You cannot make a second list. While a block is active or scheduled, you cannot add apps to the list that it uses.

If you use Chrome, also allow it on the **Settings** page before the block.

### Test your list first

1. Save your work in all apps.
2. Select **New block** on the **Now** page.
3. Open **More options**.
4. Select **Test mode**.
5. Confirm the test.
6. Make sure that each app you need opens.
7. Select **End test** on the **Now** page, or wait 5 to 10 minutes.

### Start a real block

1. Save your work in all apps.
2. Select **New block**.
3. Select the length.
4. If you want breaks, set them in **More options**.
5. Read the bar at the bottom. It shows the end time and the apps that close.
6. Select **Start block**.
7. Confirm. **You cannot cancel after this step.**

You can make a block longer with **+15 min** or **+1 hour**.

### Breaks

- **None.** The block has no free time.
- **Pomodoro.** You get a short break after each work period.
- **Allowance.** You get free minutes that you use when you want. The maximum is 15 minutes for each hour of the block.

### Schedules

1. Open **Schedules**.
2. Set the start, the end, and the days.
3. Set a last date if the schedule repeats.
4. Check every value.
5. Save the schedule.

**You cannot remove a saved schedule.** From the moment you save it, the lock rules apply.

### Time zone

This version shows and reads all times in **India Standard Time (UTC+5:30)**. You cannot change the time zone. Convert your times before you set an end time or a schedule. For example, 09:00 in India is 03:30 UTC.

### Command line

`lockdownctl` is for scripts. It prints JSON. With the AppImage, put `--ctl` before the command.

| Command | Result |
| --- | --- |
| `lockdownctl status` | Shows the state of the service. |
| `lockdownctl lists` | Shows the state, which includes your list and its id. |
| `lockdownctl create-list <name> allow <path>...` | Makes your list. |
| `lockdownctl add-app <list-id> <path>` | Adds an app. |
| `lockdownctl remove-app <list-id> <path>` | Removes an app. |
| `lockdownctl start-test <list-id> <minutes>` | Starts a test of 5 to 10 minutes. |
| `lockdownctl cancel-test <test-id>` | Stops a test. |
| `lockdownctl start-now <list-id> <minutes>` | Starts a real block. **No confirmation. You cannot cancel it.** |
| `lockdownctl schedule <list-id> <start> <end>` | Saves a schedule. **No confirmation. You cannot remove it.** Write times as `2026-12-31T09:00`, in India time. |
| `lockdownctl tighten <schedule-id> <minutes>` | Makes a one-time block longer. |

| Exit code | Meaning |
| --- | --- |
| 0 | The command worked. |
| 2 | The command has an error. |
| 3 | The service refused the command. |
| 4 | The service did not answer. |

## Install updates

Mastbound does not update itself and does not check for updates. To get a notice of a new version, select **Watch**, **Custom**, then **Releases** on the GitHub page.

Install an update only when no block is active. During a block, Mastbound can close the installer. Your list, schedules, and settings stay.

**Windows installer**

1. Download the new installer.
2. Run it over the old version.

**Windows portable zip**

Use the Windows installer of the new version. Windows does not let you replace program files that are in use.

**Debian package**

1. Download the new package.
2. Run `sudo apt install ./lockdown_<version>_amd64.deb`.

**AppImage**

1. Download the new AppImage.
2. Run it with `--install-service`, as in [AppImage](#appimage).
3. Restart the computer. The old service runs until the restart.

You cannot install updates with `apt upgrade`, `dnf`, `pacman`, or `winget`. Mastbound is not in their catalogs.

## Build from source

You need Git and the current stable [Rust](https://rustup.rs).

1. Install the build tools.

   ```sh
   # Ubuntu and Debian
   sudo apt install build-essential curl git pkg-config dpkg-dev libfontconfig1-dev libxkbcommon-dev
   ```

   On Windows, install the [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with **Desktop development with C++**.

2. Get the code.

   ```sh
   git clone https://github.com/shreevarnasrao/mastbound.git
   cd mastbound
   ```

3. Build the programs.

   ```sh
   cargo build --release --workspace
   ```

The programs are in `target/release`.

| Program | Function |
| --- | --- |
| `lockdown` | The window |
| `lockdownd` | The service that does the blocking |
| `lockdownctl` | The command line |

### Look at the window without risk

This command opens the window with sample data. It does not use the service and blocks nothing.

```sh
cargo run --release -p lockdown-ui -- --fake
```

### Make the packages

- **Linux**, on Ubuntu or Debian. This command makes the `.deb` and the AppImage in `dist`:

  ```sh
  bash scripts/package-linux.sh --inner
  ```

- **Windows.** Install [NSIS](https://nsis.sourceforge.io), then run:

  ```sh
  mkdir dist
  makensis -DVERSION=<version> -DEXES_SRC=<full path to target/release> -DOUTPUT_FILE=<full path to the new installer> packaging/windows/lockdown.nsi
  ```

### Run the tests

Run tests only on a virtual machine that you can delete. The tests start and close programs.

```sh
cargo test --workspace --no-fail-fast
cargo test -p lockdown-service --features dev-escape --no-fail-fast
```

## How it works

1. The window sends your request to the service.
2. The service saves the block in a signed file that a normal user cannot change.
3. The service checks the running programs two times each second during a block.
4. The service closes or minimizes each program that the rules do not allow.
5. If the service stops, Windows or systemd starts it again.

Mastbound has no kernel driver. A program that starts and ends in less than half a second can run. Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the design and [`docs/REDTEAM.md`](docs/REDTEAM.md) for the known limits.

## Privacy

- Mastbound has no account, no advertisements, and no telemetry.
- The service asks for the time from Google, Cloudflare, Microsoft, Amazon, and the NTP Pool. Each of them can see your IP address.
- Your data stays in `C:\ProgramData\Lockdown` on Windows and in `/var/lib/lockdown` on Linux.
- Other users of the same computer can see the status.

## Solve a problem

| Problem | Action |
| --- | --- |
| The window shows "The Lockdown service is not running". | Wait 1 minute. If the message stays, run the installer again. |
| An app that you need closes. | Wait for the end of the block. Then add the app and each helper program that it starts. |
| An app closes after its own update. | Add the app again after the block. Unsigned apps change when they update. |
| The trusted time is not OK. | Connect to the internet. Blocks stay active until the time is known. |
| You cannot connect to the internet in a block. | The block can end later than its set time, but not earlier. Put your network sign-in app on the list. |
| Your antivirus reports the app. | The app is unsigned and closes other programs. Check that the file came from this project. Then decide if you trust it. |

## Your responsibility

You decide what this software does on your computer. When you use it, you must:

1. Read this page before you install.
2. Test your list before your first real block.
3. Save your work before a block starts.
4. Check the end time, the date, and the time zone.
5. Keep a second device for emergency calls and urgent work.
6. Get agreement from each person who uses the computer.
7. Obey the law and the rules of your school or employer.

Do not use Mastbound to control, punish, or monitor another person without agreement. Do not use it to lock a person out of their own computer.

This section is safety advice. It does not change the license.

## Disclaimer

- **No warranty.** The software comes "as is". The authors make no promise that it works, that it has no errors, or that it fits your purpose.
- **No liability.** To the maximum extent that the law permits, the authors are not liable for damage from the use of this software. Damage includes lost work, lost data, lost time, lost income, and a computer that you cannot use. Sections 15 and 16 of the [license](LICENSE) apply.
- **No medical advice.** Mastbound does not treat addiction, ADHD, or any other condition. Speak to a doctor if you need help.
- **No security product.** Mastbound does not protect you from malware. An administrator, a second operating system, or a second device can go around it.
- **No promise of support.** Volunteers maintain this project.

## Report a problem

Open an issue on the [Issues page](https://github.com/shreevarnasrao/mastbound/issues). Include:

- your operating system and its version
- the version of the app
- the steps that cause the problem
- what you expected, and what occurred

Remove private data from your text and your screenshots.

For a security problem, do not open a public issue. Use **Report a vulnerability** on the [Security page](https://github.com/shreevarnasrao/mastbound/security).

## Contribute

1. Open an issue before a large change.
2. Make a fork and a branch.
3. Make one change in each pull request.
4. Add a test for the change.
5. Run `cargo fmt`, `cargo clippy`, and the tests.
6. Open a pull request.

When you contribute, you agree to share your work under the license of this project. Changes that make a block easier to end are not accepted.

## License and copyright

Copyright (C) 2026 Shreevarna S Rao

Mastbound is free software under the [GNU General Public License, version 3 only](LICENSE) (`GPL-3.0-only`). You can use, study, change, and share it. If you share a copy or a changed version, you must also give the source code under the same license. You must keep the copyright notices.

The window uses [Slint](https://slint.dev) under GPL-3.0. Other libraries have their own licenses. You can find them in each `Cargo.toml` file.

Mastbound is an independent project. No company in this document owns it, sponsors it, or approves it. All product names and trademarks belong to their owners.
