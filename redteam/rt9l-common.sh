#!/usr/bin/env bash
# RT9L common helpers, sourced by the phase scripts.
# Usage per phase script:  bash redteam/rt9l-<phase>.sh <lockdownd-binary>
set -u
DM=$(readlink -f "${1:?lockdownd binary}")
PHASE=$(basename "$0" .sh); PHASE=${PHASE#rt9l-}
ROOT_FIX=/var/lib/lockdown-test/fixtures/rt9l
FX=$ROOT_FIX/$PHASE
ST=/var/lib/lockdown-test/rt9l-$PHASE-state
RUN=/var/lib/lockdown-test/rt9l-$PHASE-run
PA=/tmp/rt9lcli.py
SLEEPBIN=$(command -v sleep || echo /bin/sleep)

install -m 0644 "$(dirname "${BASH_SOURCE[0]}")/rt9lcli.py" "$PA"
install -d -m 1777 "$ROOT_FIX" 2>/dev/null || sudo -n install -d -m 1777 "$ROOT_FIX"

stop_daemon() {
  [ -n "${DPID:-}" ] && kill "$DPID" 2>/dev/null
  sudo -n pkill -f "lockdownd run" 2>/dev/null
  pkill -f "/tmp/rt9lcli.py" 2>/dev/null
  sleep 0.5
  DPID=""
}

clean_dirs() {
  sudo -n rm -rf "$ST" "$RUN" "$FX" 2>/dev/null || rm -rf "$ST" "$RUN" "$FX"
  rm -f /tmp/rt9l-stop /tmp/w*.log /tmp/dr*.log /tmp/rt9l-A.lds /tmp/rt9l-B.lds
}

fresh_dirs() {
  rm -rf "$ST" "$RUN" "$FX"
  install -d "$ST" "$RUN" "$FX"
}

# The state phase lets the ROOT daemon create its own dirs with the production modes.
fresh_dirs_nostate() {
  sudo -n rm -rf "$ST" "$RUN" "$FX" 2>/dev/null || rm -rf "$ST" "$RUN" "$FX"
  install -d "$FX"
}

mkgame() { # $1 path, $2 marker: a sleep copy with the marker appended (unique sha256)
  mkdir -p "$(dirname "$1")"
  cp "$SLEEPBIN" "$1"; printf '%s' "$2" >> "$1"; chmod 0777 "$1"
}

start_daemon() {
  rm -f "$RUN/lockdown.sock"
  env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/daemon.log" 2>&1 &
  DPID=$!
  local i
  for i in $(seq 1 150); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.1; done
  if [ ! -S "$RUN/lockdown.sock" ]; then
    echo "EVID: daemon did not bind $RUN"; tail -5 "$FX/daemon.log"; stop_daemon; exit 1
  fi
  echo "EVID: daemon up pid=$DPID"
}

start_daemon_root() {
  sudo -n rm -f "$RUN/lockdown.sock"
  sudo -n env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/daemon.log" 2>&1 &
  DPID=$!
  local i
  for i in $(seq 1 150); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.1; done
  if [ ! -S "$RUN/lockdown.sock" ]; then
    echo "EVID: root daemon did not bind"; exit 1
  fi
  sudo -n stat -c "state dir %A %U" "$ST" | sed 's/^/EVID: /'
  sudo -n ls -l "$RUN" | sed 's/^/EVID: run: /'
}

alive() { kill -0 "${DPID:-0}" 2>/dev/null && echo ALIVE || echo DEAD; }

wait_time_ok() {
  python3 - "$RUN" <<'PY'
import subprocess, sys, time
run = sys.argv[1]
deadline = time.time() + 120
while time.time() < deadline:
    out = subprocess.run(["python3", "/tmp/rt9lcli.py", run, "--status"],
                         capture_output=True, text=True).stdout
    if '"time_ok":true' in out.replace(" ", ""):
        print("EVID: trusted time synced"); sys.exit(0)
    time.sleep(2)
print("EVID: trusted time NEVER synced in 120 s"); sys.exit(1)
PY
}

# watch $GPID for up to $2 seconds; EVID with timing
watch_pid() { # $1 label $2 seconds
  local label=$1 secs=$2 t0 t1 i
  t0=$(date +%s%N)
  for i in $(seq 1 $((secs * 10))); do kill -0 "$GPID" 2>/dev/null || break; sleep 0.1; done
  t1=$(date +%s%N)
  if kill -0 "$GPID" 2>/dev/null; then
    echo "EVID: $label ALIVE after $(( (t1 - t0) / 1000000 )) ms"
  else
    echo "EVID: $label KILLED after $(( (t1 - t0) / 1000000 )) ms"
  fi
}

call() { python3 "$PA" "$RUN" --line "$1" 2>&1; }
