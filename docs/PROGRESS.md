# Progress

## Step 2 of 6 done: the spec is frozen

The spec is `docs/SPEC.md`. The shape is `docs/ARCHITECTURE.md`. Both are on `dev`.

What works: R1 through R41 each have a test name. The lock, the clock, and Chrome are specified.

Not done: `docs/PLAN.md`, then worker tasks. No product code yet.

Nothing was copied onto `shreevarna` in this step.

## Step 1 of 6: understand Micromanager

Done as a draft on 17 Nov 2026. The note is `docs/micromanager-behavior.md`.

What works: REA `inspect_managed_artifact`, `inspect_managed_members`, and `inspect_managed_native_boundaries` ran on the installed exe and on `CTMHelper.exe`. REA `analyze_javascript_application` ran on the shipped `web` folder. Registry names were read while `locked` was `false`. No block was started.

Not done: live timer, sleep, and reboot checks. Those wait until a debug build exists.

No product code yet. Workers have not started.
