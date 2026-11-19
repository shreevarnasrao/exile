# Architecture

The owner asked for this shape on 17 Nov 2026. The reasons are below.

## Pieces

1. **Core.** One Rust library holds lists, schedules, the stricter-union rule, and trusted time. Windows and Linux both link it. UI code does not decide if an app is blocked.
2. **Windows enforcer.** A service runs as SYSTEM. It polls processes and applies R12. It does not show a window.
3. **Linux enforcer.** A systemd service runs as root. It calls the same core.
4. **UI.** A Slint window. No WebView and no Electron. Micromanager used a WebBrowser. Lockdown does not, because a page engine is extra RAM and an extra way out.
5. **Pipe.** The UI sends requests on a local pipe. The service checks a per-boot token. It logs the caller's user (Linux) or process (Windows), but does not refuse a caller because of its user: Lockdown is built for one-person computers (DECISIONS.md, pass 1). A request that loosens a lock returns an error.
6. **State.** The service writes a signed state file in a directory a normal user cannot change. The signature is a keyed hash. The key sits in a place only SYSTEM or root can read.
7. **Watchdog.** On Windows, the service recovery and a scheduled task start the service. On Linux, systemd `Restart=always` starts the service. A small user task starts the UI only. The UI is not required for R37.
8. **Time.** A time task in the core queries NTP and HTTPS `Date` headers. It stores the last good instant and a monotonic sample. Later reads add monotonic elapsed time.

## Why a service

Micromanager enforced inside the user process and used task `Power_a17008` only while a block ran. A user can stop that process. Lockdown's enforcer is SYSTEM or root so a normal quit does not end the block.

## Why the core is separate

R17, R23, and R39 must match on two operating systems. One library is the place those tests run, with no window and no admin rights.

## What the first build does not do

It does not load a kernel driver. Booting another OS remains a known limit, as the prompt allows.
