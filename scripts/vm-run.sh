#!/usr/bin/env bash
# Run a command on a Linux test VM against a committed branch. Nothing builds on Omen.
#   scripts/vm-run.sh <branch> <command...>
#   example: scripts/vm-run.sh t07-schedule cargo test -p lockdown-core
# The branch must be committed. The VM keeps a checkout and a cargo target dir per branch in
# ~/lockdown/<branch>, so a second run is fast. Hosts: LOCKDOWN_VMS (default instabox2..instabox7);
# the host is picked from the branch name, and the next one is tried when it does not answer.
# Exit: the command's exit code; 75 when no VM answers; 70 when the copy fails.
set -u
[ $# -ge 2 ] || { echo "usage: vm-run.sh <branch> <command...>" >&2; exit 2; }
branch=$1; shift
repo=$(git rev-parse --show-toplevel) || exit 2
read -r -a hosts <<<"${LOCKDOWN_VMS:-instabox2 instabox3 instabox4 instabox5 instabox6 instabox7}"
opts=(-o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=30)
n=${#hosts[@]}
start=$(( $(printf '%s' "$branch" | cksum | cut -d' ' -f1) % n ))
host=""
for i in $(seq 0 $((n-1))); do
  h=${hosts[$(( (start+i) % n ))]}
  if timeout 15 ssh "${opts[@]}" "$h" true >/dev/null 2>&1; then host=$h; break; fi
done
[ -n "$host" ] || { echo "no test VM answers (tried ${hosts[*]})" >&2; exit 75; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git -C "$repo" bundle create -q "$tmp/b.bundle" "refs/heads/$branch" || { echo "cannot bundle $branch" >&2; exit 70; }
safe=$(printf '%s' "$branch" | tr -c 'A-Za-z0-9._-' '_')
ssh "${opts[@]}" "$host" "mkdir -p ~/lockdown/bundles" && scp -q "${opts[@]}" "$tmp/b.bundle" "$host:lockdown/bundles/$safe.bundle" || { echo "copy to $host failed" >&2; exit 70; }
echo "== vm-run on $host: $*" >&2
remote='set -u
safe=$1; shift
d=~/lockdown/$safe
mkdir -p "$d"
# Hold this folder lock for the whole run, so a parallel run on this VM that is short of disk
# does not delete this folder mid-build.
exec 9>"$d.lock"
flock -n 9 || { echo "another gate for this branch runs on this VM" >&2; exit 75; }
touch "$d"
# Keep the VM clean by itself: drop branch checkouts unused for 2 days, and their bundles.
find ~/lockdown -mindepth 1 -maxdepth 1 -type d ! -name bundles ! -name "$safe" -mtime +2 -exec rm -rf {} + 2>/dev/null
find ~/lockdown/bundles -type f -mtime +2 -delete 2>/dev/null
# Low disk (under 12 GiB free; one branch build needs about 8 GiB): drop every other branch checkout too; it is rebuilt on its next run.
if [ "$(df -Pk ~ | tail -1 | tr -s " " | cut -d " " -f4)" -lt 12582912 ]; then
  for x in ~/lockdown/*/; do
    x=${x%/}; n=${x##*/}
    [ "$n" = bundles ] || [ "$n" = "$safe" ] && continue
    # A running gate holds the folder lock: keep it. Any idle folder goes.
    flock -n "$x.lock" true 2>/dev/null && rm -rf "$x"
  done
fi
cd "$d" || exit 70
[ -d .git ] || git init -q .
git fetch -q -f ~/lockdown/bundles/$safe.bundle "+refs/heads/*:refs/remotes/b/*" || exit 70
ref=$(git for-each-ref --format="%(refname)" refs/remotes/b | head -1)
git checkout -q -f --detach "$ref" && git clean -qfdx -e target || exit 70
export CARGO_TARGET_DIR="$d/target" CARGO_TERM_COLOR=never
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-3}
nice -n 10 timeout 3000 "$@"'
ssh "${opts[@]}" "$host" "bash -lc $(printf '%q' "$remote") vm-run $(printf '%q ' "$safe" "$@")"
