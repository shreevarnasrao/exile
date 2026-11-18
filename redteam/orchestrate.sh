#!/usr/bin/env bash
# rt1 red-team orchestrator. Runs ONLY in the test VM.
#   usage: bash redteam/orchestrate.sh <scenario>
#   scenarios: helper patch script cache race ipc
# Every block lasts at most 5 minutes (dev-escape cap) and every daemon is killed at the end.
set -u

SCEN=${1:?scenario required}
FTX=/var/lib/lockdown-test/fixtures
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=target/debug/lockdownd
CTL=target/debug/lockdownctl
STATE_BASE=$(mktemp -d /tmp/rt1-XXXXXX)
STATE=$STATE_BASE/state
RUN=$STATE_BASE/run
WORK=$(mktemp -d /tmp/rt1work-XXXXXX)
DAEMON=""
RDAEMON=""
say() { echo "EVID: $*"; }
die() { echo "FAIL: $*" >&2; exit 1; }

cleanup_all() {
  [ -n "$DAEMON" ] && kill "$DAEMON" 2>/dev/null
  [ -n "$DAEMON" ] && wait "$DAEMON" 2>/dev/null
  [ -n "$RDAEMON" ] && sudo -n kill "$RDAEMON" 2>/dev/null
  sudo -n rm -rf "$FTX" /var/lib/rt1-dstate /var/run/rt1-drun 2>/dev/null
  rm -rf "$STATE_BASE" "$WORK"
  return 0
}
trap cleanup_all EXIT

[ -x "$BIN" ] || die "no $BIN (build first)"
[ -x "$CTL" ] || die "no $CTL (build first)"
command -v python3 >/dev/null || die "no python3"
command -v sudo >/dev/null || die "no sudo"
sudo -n install -d -o "$(id -un)" "$FTX" || die "cannot make $FTX"
[ -w "$(dirname "$FTX")" ] || true

sleep_bin() { [ -x /bin/sleep ] && echo /bin/sleep || echo /usr/bin/sleep; }
export FTX WORK

start_child_daemon() {
  mkdir -p "$STATE" "$RUN"
  LOCKDOWN_STATE_DIR="$STATE" LOCKDOWN_RUN_DIR="$RUN" "$BIN" run &
  DAEMON=$!
  for _ in $(seq 1 100); do
    [ -S "$RUN/lockdown.sock" ] && break
    sleep 0.1
  done
  [ -S "$RUN/lockdown.sock" ] || die "no socket at $RUN"
}

# -------------------------------------------------------------- A: allowlist helper folder
if [ "$SCEN" = helper ]; then
  start_child_daemon
  python3 redteam/rtscen.py "$RUN" helper
  exit 0
fi

# -------------------------------------------------------------- B: blocklist patched copy
if [ "$SCEN" = patch ]; then
  start_child_daemon
  python3 redteam/rtscen.py "$RUN" patch
  exit 0
fi

# -------------------------------------------------------------- C: shebang script app
if [ "$SCEN" = script ]; then
  start_child_daemon
  python3 redteam/rtscen.py "$RUN" script
  exit 0
fi

# -------------------------------------------------------------- G: stale sha cache allowlist
if [ "$SCEN" = cache ]; then
  start_child_daemon
  python3 redteam/rtscen.py "$RUN" cache
  exit 0
fi

# -------------------------------------------------------------- F: short-lived process race
if [ "$SCEN" = race ]; then
  start_child_daemon
  python3 redteam/rtscen.py "$RUN" race
  exit 0
fi

# -------------------------------------------------------------- D: IPC and state, root daemon
if [ "$SCEN" = ipc ]; then
  # A root daemon with the real dir layout (dev-escape keeps it fixture-only, R47).
  sudo -n install -d -o root -g root /var/lib/rt1-dstate /var/run/rt1-drun \
    || die "cannot make root dirs"
  sudo -n env LOCKDOWN_STATE_DIR=/var/lib/rt1-dstate LOCKDOWN_RUN_DIR=/var/run/rt1-drun \
    "$BIN" run &
  RDAEMON=$!
  for _ in $(seq 1 100); do
    [ -S /var/run/rt1-drun/lockdown.sock ] && break
    sleep 0.1
  done
  [ -S /var/run/rt1-drun/lockdown.sock ] || die "root daemon made no socket"
  say "D1 dir and file modes with a root daemon:"
  sudo -n ls -la /var/lib/rt1-dstate /var/run/rt1-drun 2>&1 | sed 's/^/D1> /'
  say "D2 state tamper attempts as nobody (real 0700 root state dir):"
  for prog in "ls /var/lib/rt1-dstate" "sh -c 'echo x > /var/lib/rt1-dstate/state.lds'" "rm -f /var/lib/rt1-dstate/state.lds" "mv /var/lib/rt1-dstate/state.lds /var/lib/rt1-dstate/x"; do
    msg=$(sudo -n -u nobody sh -c "$prog" 2>&1); rc=$?
    say "D2> [$prog] rc=$rc msg=$(echo "$msg" | head -1)"
  done
  cp redteam/rtcli_probes.py /tmp/rt1-probes.py 2>/dev/null || cp "$HERE/rtcli_probes.py" /tmp/rt1-probes.py
  chmod 644 /tmp/rt1-probes.py
  sudo -n install -d -o "$(id -un)" "$FTX"
  F=$FTX/rt1d; mkdir -p "$F"
  sudo -n install -m 755 -o "$(id -un)" "$(sleep_bin)" "$F/game"
  chmod 755 "$F/game"
  # Test user locks a normal 5-minute block on the root daemon (dev build caps it at 5).
  say "D5 test user starts a normal 5-min StartNow block on the root daemon:"
  python3 "$HERE/rtcli.py" /var/run/rt1-drun wait-time
  python3 "$HERE/rtcli.py" /var/run/rt1-drun create-list d1 rt1d-block block "$F/game"
  python3 "$HERE/rtcli.py" /var/run/rt1-drun start-now d1 5 d1s
  say "D6 second-client attacks as nobody, with the real token, while locked:"
  sudo -n -u nobody python3 /tmp/rt1-probes.py 2>&1 | head -40
  say "D7 the blocked app really is enforced meanwhile:"
  "$F/game" 300 >/dev/null 2>&1 &
  GPID=$!
  sleep 3
  if sudo -n test -d /proc/$GPID; then echo "D7> still alive pid=$GPID (BAD)"; kill -9 $GPID; else echo "D7> blocked app was killed (held)"; fi
  wait "$GPID" 2>/dev/null
  say "D8 ending the block the sanctioned way, then the same attacks again:"
  python3 "$HERE/rtcli.py" /var/run/rt1-drun dev-escape
  sudo -n -u nobody python3 /tmp/rt1-probes.py unlocked 2>&1 | head -20
  sudo -n kill "$RDAEMON" 2>/dev/null
  wait "$RDAEMON" 2>/dev/null
  RDAEMON=""
  exit 0
fi


if [ "$SCEN" = deleted ]; then
  start_child_daemon
  python3 redteam/rtscen.py "$RUN" deleted
  exit 0
fi

if [ "$SCEN" = links ]; then
  start_child_daemon
  python3 redteam/rtscen.py "$RUN" links
  exit 0
fi

die "unknown scenario $SCEN"

if [ "$SCEN" = aux ]; then
  start_child_daemon
  say "D9 R45 look-alike: a normal user cannot plant an exe in the exempt dirs:"
  ls -ld /usr/libexec /usr/lib/systemd /usr/lib/xorg /usr/bin 2>&1 | sed 's/^/D9> /'
  for prog in "mkdir /usr/libexec/rt1x" "touch /usr/bin/rt1x" "mkdir /usr/lib/tag1" ; do
    msg=$(sudo -n -u nobody sh -c "$prog" 2>&1); rc=$?
    say "D9> [$prog] rc=$rc msg=$(echo "$msg" | head -1)"
  done
  say "D10 second-wave cap: 16 hello clients + a 17th:"
  python3 - "$RUN" <<'PY'
import json, socket, sys
run_dir = sys.argv[1]
token = open(f"{run_dir}/token").read().strip()
socks = []
for i in range(16):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(10)
    s.connect(f"{run_dir}/lockdown.sock")
    s.sendall(json.dumps({"req":"hello","protocol":1,"token":token}).encode()+b"\n")
    r = s.makefile("r").readline().strip()
    socks.append((s,r))
print("EVID: D10> 16 hello replies ok:", sum(1 for _,r in socks if '"ok"' in r), "of 16")
try:
    x = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); x.settimeout(10)
    x.connect(f"{run_dir}/lockdown.sock")
    x.sendall(json.dumps({"req":"hello","protocol":1,"token":token}).encode()+b"\n")
    r = x.makefile("r").readline().strip()
    print("EVID: D10> 17th hello reply:", repr(r))
except OSError as e:
    print("EVID: D10> 17th client:", e)
PY
  exit 0
fi
