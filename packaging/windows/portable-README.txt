Lockdown portable (unsigned)
============================

This folder has the three Lockdown programs, made for Windows 64-bit:

  lockdown.exe      the app with the settings window (tray area). Start it with
                    --background to keep it hidden in the tray area.
  lockdownd.exe     the service. It enforces the blocks. Run as administrator.
  lockdownctl.exe   the command line. Use it to script the service.

Install the service (admin)
---------------------------
First copy the three files into C:\Program Files\Lockdown: install refuses to run
from any other folder, because the service must live where only administrators can
change its files. Then right-click install-service.cmd in that folder and choose
"Run as administrator". It creates the Windows service, the watchdog tasks, the
Safe Mode keys and the data dirs, and it starts the service. Nothing else is
installed. To start the hidden app with every login, add a Run entry for
lockdown.exe --background yourself (or use the installer,
Lockdown-Setup-<version>-unsigned.exe, which is part of the release).

This build is not signed. Windows SmartScreen may warn you the first time you start
an exe here. That warning is expected; Run anyway.

While a block is active or scheduled, there is no way out (R22)
---------------------------------------------------------------
Every change that ends a block early is refused, and so is the removal:

  lockdownd.exe uninstall

says "A block is active or scheduled. Lockdown cannot be removed until every block
has ended." while a block is active, and it goes ahead only when every block has
ended. The service alone knows the schedule; it is the judge, not this folder.

Where things live
-----------------
  service data (the signed saved state):  C:\ProgramData\Lockdown
  logs in the Windows event log:           source "Lockdown"

Uninstall (admin)
-----------------
  1. Run "lockdownd.exe uninstall" as administrator. It refuses while a block is
     active or scheduled (R22) or while the service does not answer; it stops the
     service, deletes it, removes the watchdog tasks and the Safe Mode keys, and
     clears its data dir when it goes through.
  2. Delete this folder and any shortcut you made.
