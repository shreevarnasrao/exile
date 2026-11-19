#!/usr/bin/env bash
# rt7l round 4: the prerm decision table (with rewritten temp paths, no real install
# touched) and the systemd unit check. Root use is limited to running the prerm
# emulation the way dpkg would (dpkg prerm always runs as root); no product install.
# Usage: bash redteam/rt7lround4.sh <lockdownd-path>
set -u
DM=$1
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=/tmp/rt7l-prerm
DMABS=$(readlink -f "$DM")

echo "EVID: R4 daemon binary used for stubs: $DMABS"

# --- prerm emulation: rewrite the two absolute paths into $WORK, then drive the stub.
sudo rm -rf "$WORK"; mkdir -p "$WORK/lib" "$WORK/bin"
REPO=$(cd "$HERE/.." && pwd)
sed -e "s|/usr/lib/lockdown/lockdownd|$WORK/bin/stub|g" -e "s|/var/lib/lockdown|$WORK/lib|g" \
  "$REPO/packaging/linux/deb/prerm" > "$WORK/prerm"
chmod +x "$WORK/prerm"
grep -n "LOCKDOWN=\|STATE_DIR=" "$WORK/prerm"

case_start() { echo "---- prerm case: $1"; }
expect() { # $1 expected rc-class text
  actual=$2
  if [ "$actual" = "$1" ]; then echo "EVID: prerm case result: $actual (expected $1) MATCH"; else echo "EVID: prerm case result: $actual (expected $1) MISMATCH"; fi
}

for stub_rc in 0 3 4; do
  case_start "stub exits $stub_rc, state file present"
  printf '#!/bin/sh\nexit %s\n' "$stub_rc" > "$WORK/bin/stub"; chmod +x "$WORK/bin/stub"
  echo "LDS1 00" > "$WORK/lib/state.lds"; echo "LDS1 00" > "$WORK/lib/state.bak.lds"
  OUT=$(sh "$WORK/prerm" 2>&1); RC=$?
  expect "$([ "$stub_rc" = 0 ] && echo 0 || echo 1)" "$RC"
  echo "EVID: stub rc=$stub_rc with state -> prerm rc=$RC; last line: $(echo "$OUT" | tail -1 | head -c 90)"
done

case_start "stub exits 4, state files ABSENT"
printf '#!/bin/sh\nexit 4\n' > "$WORK/bin/stub"; chmod +x "$WORK/bin/stub"
rm -f "$WORK/lib/state.lds" "$WORK/lib/state.bak.lds"
OUT=$(sh "$WORK/prerm" 2>&1); RC=$?
echo "EVID: prerm rc=$RC (0 = removal allowed; intended only when nothing is saved)"
echo "EVID: output: $(echo "$OUT" | tail -1 | head -c 90)"

case_start "stub exits 4, only the PRIMARY file exists"
echo "LDS1 00" > "$WORK/lib/state.lds"
OUT=$(sh "$WORK/prerm" 2>&1); RC=$?
expect 1 "$RC"
echo "EVID: prerm rc=$RC with only state.lds present"

case_start "the real uninstall-check binary against a DEAD service, no state"
sudo rm -rf /var/lib/lockdown 2>/dev/null
pkill -f 'lockdownd run' 2>/dev/null; sleep 0.5
"$DMABS" uninstall-check >/dev/null 2>&1; RC=$?
echo "EVID: real lockdownd uninstall-check with no service: rc=$RC (4 = unreachable path)"
echo "EVID: real /var/lib/lockdown exists: $([ -e /var/lib/lockdown ] && echo yes || echo no)"

# --- systemd unit checks (read-only): verify, and the restart-limit defaults.
echo "---- systemd unit"
systemd-analyze verify "$REPO/packaging/linux/lockdownd.service" 2>&1 || true
grep -E "Restart|RestartSec|KillMode|OOMScore|StartLimit|User=" "$REPO/packaging/linux/lockdownd.service"
systemctl show -p StartLimitIntervalUSec -p StartLimitBurst 2>/dev/null | head -2 || echo "EVID: systemctl show defaults unavailable"
sudo rm -rf "$WORK"
echo "== round 4 done"
