# Decisions

## 17 Nov 2026: research stays out of the repo

Micromanager binaries and the web UI stay in `/tmp/mm-rea` on the server. The repo keeps behavior notes only. No decompiled source is committed.

Reason: the new program is written from our spec. Cold Turkey's files are evidence, not source.

## 17 Nov 2026: do not copy files onto shreevarna

The owner said not to download or copy anything onto the Windows laptop `shreevarna`.

What we do: edit and build on the server. Do not `scp` to that PC. Do not run an installer there. Do not `git pull` there.

What changes if we ignore it: the laptop disk and the live account get Lockdown files before the owner asked.

Windows tests that need a real session wait for another machine, or for a later yes. R41 still forbids a long block on that account.
