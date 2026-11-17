# Progress

## Step 1 of 6: understand Micromanager

Done as a draft on 17 Nov 2026. The note is `docs/micromanager-behavior.md`.

What works: REA `inspect_managed_artifact`, `inspect_managed_members`, and `inspect_managed_native_boundaries` ran on the installed exe and on `CTMHelper.exe`. REA `analyze_javascript_application` ran on the shipped `web` folder. Registry names were read while `locked` was `false`. No block was started.

Not done: live timer, sleep, and reboot checks. Those wait until a debug build exists. The spec is next.

No product code yet. Workers have not started.
