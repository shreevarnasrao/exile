#!/usr/bin/env bash
# Linux CI launcher. Runs on this machine only as a launcher: it sends the
# committed inner script to a Linux test VM through scripts/vm-run.sh.
# Nothing builds here.
#   scripts/ci-linux.sh [branch]    (branch default: dev)
# It exits with the inner script's exit code.
set -u
branch=${1:-dev}
dir=$(cd "$(dirname "$0")" && pwd)
exec "$dir/vm-run.sh" "$branch" bash scripts/ci-linux-inner.sh
