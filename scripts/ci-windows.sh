#!/usr/bin/env bash
# ci-windows.sh [branch] (default dev): run the Windows CI on the laptop for a
# committed branch. Launcher only; nothing builds on this machine (Omen).
#
#   scripts/ci-windows.sh t22-ci-windows
#     -> scripts/win-run.sh t22-ci-windows \
#          'powershell -NoProfile -ExecutionPolicy Bypass -File scripts\ci-windows.ps1'
#     -> exits with that run's code.
#
# win-run.sh bundles the committed branch, copies it to C:\lockdown-ci\<branch>\ on
# the laptop (host LOCKDOWN_WIN, key ~/.ssh/win_build), and runs the one command
# from this line there. See scripts/win-run.sh for the checkout steps.
set -u
branch=${1:-dev}
dir=$(cd "$(dirname "$0")" && pwd)
exec "$dir/win-run.sh" "$branch" \
  'powershell -NoProfile -ExecutionPolicy Bypass -File scripts\ci-windows.ps1'
