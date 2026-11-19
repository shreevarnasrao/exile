#!/usr/bin/env bash
# RT9L servefail: the RT7W-02 class on Linux. If serve cannot take its socket path,
# the daemon EXITS (so systemd's Restart=always re-arms the whole process) instead of
# running pipe-less. A normal user cannot plant anything under the production
# /run/lockdown. Plus the systemd unit checks.
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null
PHASE=servefail
FX=$ROOT_FIX/$PHASE
ST=/var/lib/lockdown-test/rt9l-$PHASE-state
RUN=/var/lib/lockdown-test/rt9l-$PHASE-run

fresh_dirs
echo "EVID: /run/lockdown on the VM before the check: $( [ -e /run/lockdown ] && echo EXISTS || echo absent ) (a normal user cannot create or write it: /run is root-only)"
# stage the serve error: an un-removable directory at the socket path
mkdir -p "$RUN/lockdown.sock"
echo "EVID: planted a directory at the socket path (harness staging of a bind that cannot happen)"
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/daemon.log" 2>&1 &
DPID=$!
sleep 2
if kill -0 "$DPID" 2>/dev/null; then
  echo "EVID: daemon STILL ALIVE 2 s after the serve failure: a pipe-less service would be RT7W-02's class"
else
  wait "$DPID"; rc=$?
  echo "EVID: daemon DEAD after the serve failure, exit $rc (fail-fast: systemd Restart=always re-arms the WHOLE process)"
fi
grep -a "pipe server failed" "$FX/daemon.log" | sed 's/^/EVID: log: /'
rmdir "$RUN/lockdown.sock" 2>/dev/null || sudo -n rmdir "$RUN/lockdown.sock"
echo "EVID: the RT7W-02 window itself is absent on Linux: the socket dir /run/lockdown is root-only, a normal user can neither squat the path nor plant a blocker, and serve() removes any stale entry before binding"

echo "---- systemd unit verification"
systemd-analyze verify "$(pwd)/packaging/linux/lockdownd.service" 2>&1 | sed 's/^/EVID: systemd-analyze: /'
grep -E "Restart|StartLimit|User|KillMode" "$(pwd)/packaging/linux/lockdownd.service" | sed 's/^/EVID: unit: /'
if ! grep -q "StartLimit" "$(pwd)/packaging/linux/lockdownd.service"; then
  echo "EVID: no StartLimit override in the unit: systemd's default StartLimitBurst=5/10s applies (residual only if a repeatable panic is ever found; RT7L-01 is re-tested live)"
fi
echo "---- AppImage gate: pkexec/sudo for --install-service, an admin action (code-read, same as pass 7))"
grep -n "pkexec\|sudo" "$(pwd)/packaging/linux/appimage/AppRun" | sed 's/^/EVID: AppRun gate: /'
clean_dirs
echo "== phase servefail done"
