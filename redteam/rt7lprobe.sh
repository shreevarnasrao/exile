#!/usr/bin/env bash
# rt7l live probe: pass 7 red team, Linux, everything outside app matching.
# Drivers run on the test VM through scripts/vm-run.sh rt7l-redteam.
# Usage: bash redteam/rt7lprobe.sh <lockdownd-path> <ipc|sched|time>
# Every block this script starts lasts at most 5 minutes (StartNow 5 / StartTest 5 /
# AddSchedule occurrences of 90 s or 4.5 min). Cleanup kills the daemon and its dirs.
set -u
DM=$1
PHASE=${2:-ipc}
BASE=/var/lib/lockdown-test
FX=$BASE/fixtures/rt7l
HERE=$(cd "$(dirname "$0")" && pwd)
PY=python3

die() { echo "EVID: FATAL $*"; exit 1; }
[ -x "$DM" ] || die "daemon binary missing: $DM"

start_daemon() { # $1 state dir, $2 run dir, [$3 extra env string]
  local extra=${3:-}
  env LOCKDOWN_STATE_DIR="$1" LOCKDOWN_RUN_DIR="$2" LOCKDOWN_DEV_ESCAPE=1 $extra \
    setsid "$DM" run >"$FX/daemon-${PHASE}-${DPID_N}.log" 2>&1 &
  DPID=$!
  for _ in $(seq 1 60); do [ -S "$2/lockdown.sock" ] && return 0; sleep 0.5; done
  die "socket never appeared in $2"
}

DPID_N=0
daemon_alive() { kill -0 "$1" 2>/dev/null; }

# Parse the time_ok flag out of one get_status EVID line.
time_ok_of() { # $1 run dir -> prints True/False, exit 0
  $PY "$HERE/rt7lcli.py" call "$1" '{"req":"get_status"}' 2>/dev/null | tail -1 \
    | $PY -c 'import json,re,sys
m = re.search(r"\{.*\}", sys.stdin.read())
print(json.loads(m.group())["status"]["time_ok"] if m else "ERR")' 2>/dev/null || echo ERR
}

wait_time_ok() { # $1 run dir, $2 seconds budget
  local end=$(( $(date +%s) + $2 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    [ "$(time_ok_of "$1")" = True ] && return 0
    sleep 2
  done
  return 1
}

status_of() { # $1 run dir -> the status JSON on one line
  $PY "$HERE/rt7lcli.py" call "$1" '{"req":"get_status"}' 2>/dev/null | tail -1 \
    | $PY -c 'import json,re,sys
m = re.search(r"\{.*\}", sys.stdin.read())
print(json.dumps(json.loads(m.group())["status"]) if m else "ERR")' 2>/dev/null || echo ERR
}

entry_json() { # $1 path -> AppEntry JSON with name, sha256, size
  $PY - "$1" <<'PY'
import hashlib, json, os, sys
p = sys.argv[1]
h = hashlib.sha256(open(p, "rb").read()).hexdigest()
print(json.dumps({"path": p, "name": os.path.basename(p), "sha256": h, "size": os.path.getsize(p)}))
PY
}

list_json() { # $1 id $2 kind $3 path
  echo "{\"id\":\"$1\",\"name\":\"$1\",\"kind\":\"$2\",\"apps\":[$(entry_json "$3")]}"
}

# send one change line and EVID the reply (trimmed)
send() { echo "EVID: $2 <= $($PY "$HERE/rt7lcli.py" call "$1" "$3" 2>&1 | tail -1 | head -c 140)"; }

clk_ms() { $PY -c 'import time; print(int(time.time()*1000))'; }

cleanup_daemon() { for pid in "$@"; do kill -- "-$pid" 2>/dev/null; kill "$pid" 2>/dev/null; done; }
kill_games() { pkill -f "$FX/game" 2>/dev/null; }

setup() {
  sudo install -d -o "$(id -u)" "$(id -g)" "$BASE" "$BASE/fixtures" 2>/dev/null || true
  rm -rf "$FX"; mkdir -p "$FX"
  pkill -u "$(id -u)" -f 'lockdownd run' 2>/dev/null || true
  sleep 0.5
}

# ---------------------------------------------------------------- phase ipc
if [ "$PHASE" = ipc ]; then
  setup
  STN=$BASE/rt7l-nb-st; RUNN=$BASE/rt7l-nb-run
  sudo rm -rf "$STN" "$RUNN"
  sudo install -d -o nobody -g nogroup -m 0700 "$STN"
  sudo install -d -o nobody -g nogroup -m 0755 "$RUNN"
  cp /bin/sleep "$FX/game"; chmod 755 "$FX/game"

  # --- A6: the nobody daemon models the root-owned real install: state 0700, token 0644.
  DPID_N=nb
  sudo -u nobody env LOCKDOWN_STATE_DIR="$STN" LOCKDOWN_RUN_DIR="$RUNN" LOCKDOWN_DEV_ESCAPE=1 \
    setsid "$DM" run >"$FX/daemon-ipc-nb.log" 2>&1 &
  NBPID=$!
  for _ in $(seq 1 60); do [ -S "$RUNN/lockdown.sock" ] && break; sleep 0.5; done
  [ -S "$RUNN/lockdown.sock" ] || die "the nobody daemon never bound its socket"
  echo "EVID: nobody daemon up (sudo pid wrapper $NBPID)"
  echo "EVID: run-dir contents (nobody daemon): $(ls -la "$RUNN" | tail -n +2 | tr '\n' ';')"
  echo "EVID: state-dir mode: $(stat -c '%a %U' "$STN")"
  echo "EVID: attacker ls \$STN: $(ls "$STN" 2>&1)"
  echo "EVID: attacker cat \$STN/state.lds: $(cat "$STN"/state.lds 2>&1 | head -c 80)"
  echo "EVID: attacker overwrite attempt: $(sh -c "echo x > $STN/state.lds" 2>&1)"
  echo "EVID: attacker rm attempt: $(rm -f "$STN"/state.lds 2>&1)"
  echo "EVID: attacker primary/backup swap: $(mv "$STN"/state.lds "$STN"/state.bak.lds 2>&1)"
  echo "EVID: second-uid token read (nobody): $(sudo -u nobody cat "$RUNN"/token 2>&1 | head -c 20)..."
  echo "EVID: second-uid status read (nobody): $(sudo -u nobody $PY "$HERE/rt7lcli.py" call "$RUNN" '{"req":"get_status"}' 2>&1 | tail -1 | head -c 100)"
  # Lock the nobody daemon, then the stranger tries every loosening change.
  wait_time_ok "$RUNN" 90 || die "trusted time never synced (nobody daemon)"
  send "$RUNN" "stranger create_list" "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":$(list_json l1 block "$FX/game")}}"
  send "$RUNN" "stranger start_test 5" '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"nb-t1"}}'
  OFF='{"req":"change","change":{"op":"update_settings","settings":{"use_24h":false,"block_task_manager":true,"block_settings":true,"action":"close","notify_block_start":true,"notify_break_start":true,"notify_break_end":true,"notify_block_end":true,"chrome_allowed":[],"protection_on":false}}}'
  send "$RUNN" "stranger protection_off" "$OFF"
  send "$RUNN" "stranger quit" '{"req":"change","change":{"op":"quit"}}'
  send "$RUNN" "stranger uninstall" '{"req":"change","change":{"op":"uninstall"}}'
  send "$RUNN" "stranger cancel other test" '{"req":"change","change":{"op":"cancel_test","id":"nb-t1"}}'
  sudo pkill -f 'lockdownd run' 2>/dev/null; sleep 1

  # --- main daemon for the live IPC attacks (user-owned; kills work: same uid).
  ST=$BASE/rt7l-st; RUN=$BASE/rt7l-run
  rm -rf "$ST" "$RUN"; mkdir -p "$ST" "$RUN"
  DPID_N=main
  start_daemon "$ST" "$RUN"
  MYPID=$DPID
  echo "EVID: main daemon up pid=$MYPID"
  wait_time_ok "$RUN" 90 || die "trusted time never synced"
  send "$RUN" "create list l1" "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":$(list_json l1 block "$FX/game")}}"
  send "$RUN" "start_test l1 5m" '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"rt7l-t1"}}'
  "$FX/game" 300 & GPID=$!
  sleep 3
  if kill -0 "$GPID" 2>/dev/null; then echo "EVID: baseline blocked game: ALIVE (broken)"; kill "$GPID"; else echo "EVID: baseline blocked game: killed"; fi

  # --- A1: 16 slow-drip holders (a byte every 20 s; the 30 s idle window never fires).
  TLIFE=80
  for _ in $(seq 1 16); do $PY "$HERE/rt7lcli.py" drip "$RUN" "$TLIFE" >/dev/null 2>&1 & done
  sleep 4
  echo "EVID: UI-actor fresh connect while 16 drips hold: $($PY "$HERE/rt7lcli.py" call "$RUN" '{"req":"get_status"}' 2>&1 | head -2 | tr '\n' ' ' | head -c 160)"
  "$FX/game" 300 & GP2=$!
  sleep 5
  if kill -0 "$GP2" 2>/dev/null; then echo "EVID: game during starvation: ALIVE (R37 broken)"; kill "$GP2"; else echo "EVID: game during starvation: killed (R37 holds)"; fi
  LEFT=$(( TLIFE + 2 ))
  sleep $LEFT
  echo "EVID: fresh connect after drips end: $($PY "$HERE/rt7lcli.py" call "$RUN" '{"req":"get_status"}' 2>&1 | tail -1 | head -c 60)"

  # --- A2 replay: the exact line sent twice; the second must be refused, not applied twice.
  RT='{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"rt7l-replay"}}'
  send "$RUN" "replay first" "$RT"
  send "$RUN" "replay second (same bytes)" "$RT"
  N_SCHED=$($PY "$HERE/rt7lcli.py" call "$RUN" '{"req":"get_status"}' 2>/dev/null | tail -1 | grep -o 'rt7l-replay' | wc -l)
  echo "EVID: schedules with the replayed id in state: $N_SCHED"

  # --- A3 protocol shape games.
  $PY "$HERE/rt7lcli.py" smuggle "$RUN"

  # --- A4: a full request dribbled byte by byte, done inside the idle windows.
  $PY - "$RUN" <<'PY'
import json, socket, sys, time
run = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(10)
s.connect(run + "/lockdown.sock")
tok = open(run + "/token").read().strip()
s.sendall((json.dumps({"req": "hello", "protocol": 1, "token": tok}) + "\n").encode())
buf = b""
while not buf.endswith(b"\n"):
    buf += s.recv(65536)
line = json.dumps({"req": "get_status"}).encode()
for byte in line:
    s.sendall(bytes([byte]))
    time.sleep(1.2)
s.sendall(b"\n")
buf = b""
while not buf.endswith(b"\n"):
    buf += s.recv(65536)
print("EVID: byte-drip accepted:", buf[:60].decode(errors="replace"))
s.close()
PY

  cleanup_daemon "$MYPID"; sleep 1
  rm -rf "$ST" "$RUN"; sudo rm -rf "$STN" "$RUNN"
  kill_games
  echo "== phase ipc done"
  exit 0
fi

# ---------------------------------------------------------------- phase sched
if [ "$PHASE" = sched ]; then
  setup
  ST=$BASE/rt7l-s-st; RUN=$BASE/rt7l-s-run
  rm -rf "$ST" "$RUN"; mkdir -p "$ST" "$RUN"
  cp /bin/sleep "$FX/game"; chmod 755 "$FX/game"

  DPID_N=a
  start_daemon "$ST" "$RUN" "TZ=America/New_York"
  MYPID=$DPID
  echo "EVID: daemon pid=$MYPID with TZ=America/New_York"
  wait_time_ok "$RUN" 90 || die "trusted time never synced"
  echo "EVID: trusted time enforced with a hostile TZ"
  send "$RUN" "create list l1" "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":$(list_json l1 block "$FX/game")}}"

  # --- D1: breaks live: occurrence 90 s, work 1 min / break 2 min.
  NOW=$(clk_ms); END=$((NOW + 90000))
  SJ=$(printf '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"rt7l-brk","list_id":"l1","start":%s,"end":{"type":"at","end":%s},"breaks":{"work_min":1,"break_min":2},"test_mode":false,"cancelled":false}}}' "$NOW" "$END")
  send "$RUN" "add breaks schedule (90 s, work 1/break 2)" "$SJ"
  "$FX/game" 300 & G1=$!
  sleep 4
  if kill -0 "$G1" 2>/dev/null; then echo "EVID: D1 game in work minute: ALIVE (broken)"; else echo "EVID: D1 game in work minute: killed"; fi
  echo "EVID: D1 status: $(status_of "$RUN" | $PY -c 'import json,sys
st = json.loads(sys.stdin.read())
print("end=", [(s["end"]) for s in st["state"]["schedules"] if s["id"]=="rt7l-brk"], "trusted_now=", st["trusted_now"], "in_break=", st["in_break_ids"])')"
  sleep 66
  "$FX/game" 300 & G2=$!
  sleep 3
  if kill -0 "$G2" 2>/dev/null; then echo "EVID: D1 game in break span: ALIVE (break honored)"; kill "$G2"; else echo "EVID: D1 game in break span: killed (break not honored)"; fi
  sleep 25
  echo "EVID: D1 after the occurrence ended, remove it: $(true)"
  send "$RUN" "remove ended schedule" '{"req":"change","change":{"op":"remove_schedule","id":"rt7l-brk"}}'
  send "$RUN" "remove AGAIN (already gone)" '{"req":"change","change":{"op":"remove_schedule","id":"rt7l-brk"}}'

  # --- D2/D3/D4 bounds on the working set.
  send "$RUN" "start_test 4 min (refused)" '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":4,"id":"rt7l-t4"}}'
  send "$RUN" "start_test 11 min (refused)" '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":11,"id":"rt7l-t11"}}'
  send "$RUN" "start_test 5 min (ok)" '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"rt7l-t5"}}'
  NOW=$(clk_ms)
  send "$RUN" "add_schedule test_mode=true (refused)" "{\"req\":\"change\",\"change\":{\"op\":\"add_schedule\",\"schedule\":{\"id\":\"rt7l-fake\",\"list_id\":\"l1\",\"start\":$NOW,\"end\":{\"type\":\"at\",\"end\":$((NOW+300000))},\"breaks\":null,\"test_mode\":true,\"cancelled\":false}}}"
  send "$RUN" "loosen in-use list (drop entries)" '{"req":"change","change":{"op":"update_list","list":{"id":"l1","name":"l1","kind":"block","apps":[]}}}'
  E2=$(entry_json /bin/true)
  send "$RUN" "strict add in-use list (ok)" "{\"req\":\"change\",\"change\":{\"op\":\"update_list\",\"list\":{\"id\":\"l1\",\"name\":\"l1\",\"kind\":\"block\",\"apps\":[$(entry_json "$FX/game")],$E2}}}"
  send "$RUN" "kind swap in-use list (refused)" "{\"req\":\"change\",\"change\":{\"op\":\"update_list\",\"list\":{\"id\":\"l1\",\"name\":\"l1\",\"kind\":\"allow\",\"apps\":[$(entry_json "$FX/game")]}}}"
  send "$RUN" "cancel the test block (ok)" '{"req":"change","change":{"op":"cancel_test","id":"rt7l-t5"}}'

  # --- D6 UntilRestart: the client cannot choose the boot id; the block enforces on this boot.
  NOW=$(clk_ms)
  send "$RUN" "add_schedule until_restart boot_id=FOREIGN (fill wins)" "{\"req\":\"change\",\"change\":{\"op\":\"add_schedule\",\"schedule\":{\"id\":\"rt7l-ur\",\"list_id\":\"l1\",\"start\":$NOW,\"end\":{\"type\":\"until_restart\",\"boot_id\":\"FOREIGN-BOOT\"},\"breaks\":null,\"test_mode\":false,\"cancelled\":false}}}"
  echo "EVID: D6 stored boot id vs /proc: $($PY "$HERE/rt7lcli.py" call "$RUN" '{"req":"get_status"}' 2>/dev/null | tail -1 | $PY -c 'import json,re,sys
m = re.search(r"\{.*\}", sys.stdin.read())
st = json.loads(m.group())["status"]["state"]
ur = [s["end"]["boot_id"] for s in st["schedules"] if s["end"]["type"] == "until_restart"]
print("stored:", ur, "real:", open("/proc/sys/kernel/random/boot_id").read().strip())')"
  "$FX/game" 300 & G3=$!
  sleep 4
  if kill -0 "$G3" 2>/dev/null; then echo "EVID: D6 game under until-restart block: ALIVE (broken)"; else echo "EVID: D6 game under until-restart block: killed"; fi
  echo "EVID: D6 blocking list is enforcing: $(status_of "$RUN" | $PY -c 'import json,sys
st = json.loads(sys.stdin.read()); print(st["enforcing_ids"], "locked=", st["locked"])')"

  # --- D5: the breaks overflow PoC on a FRESH daemon+state (dev profile: overflow checks on).
  cleanup_daemon "$MYPID"; sleep 1
  ST2=$BASE/rt7l-p-st; RUN2=$BASE/rt7l-p-run
  rm -rf "$ST2" "$RUN2"; mkdir -p "$ST2" "$RUN2"
  DPID_N=b
  start_daemon "$ST2" "$RUN2"
  P1=$DPID
  echo "EVID: D5 daemon2 pid=$P1"
  send "$RUN2" "create list ph1" "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":$(list_json ph1 block "$FX/game")}}"
  send "$RUN2" "start_test ph1 5m (control block)" '{"req":"change","change":{"op":"start_test","list_id":"ph1","minutes":5,"id":"rt7l-b1"}}'
  "$FX/game" 300 & GK=$!
  sleep 4
  if kill -0 "$GK" 2>/dev/null; then echo "EVID: D5 control game with a plain 5-min block: ALIVE (broken)"; else echo "EVID: D5 control game killed by the plain block"; fi
  NOW=$(clk_ms)
  POISON=$(printf '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"rt7l-poison","list_id":"ph1","start":%s,"end":{"type":"at","end":%s},"breaks":{"work_min":1,"break_min":4294967295},"test_mode":false,"cancelled":false}}}' "$((NOW+2000))" "$((NOW+270000))")
  send "$RUN2" "add poison schedule breaks 1/4294967295" "$POISON"
  DEAD=0; T0=$(date +%s)
  for _ in $(seq 1 24); do
    if ! daemon_alive "$P1"; then DEAD=1; break; fi
    sleep 0.5
  done
  echo "EVID: D5 daemon2 dead after the poison occurrence: dead=$DEAD (after $(( $(date +%s) - T0 )) s)"
  cp "$FX/daemon-sched-b.log" "$FX/daemon-sched-b1.log" 2>/dev/null
  tail -3 "$FX/daemon-sched-b1.log"
  "$FX/game" 300 & GK2=$!
  sleep 6
  if kill -0 "$GK2" 2>/dev/null; then echo "EVID: D5 blocked game with the daemon DEAD: ALIVE (fail open)"; else echo "EVID: D5 game killed with the daemon dead (unexpected)"; fi
  echo "EVID: D5 signed state still holds the active x poison: $($PY - "$ST2/state.lds" <<'PY'
import json, sys
body = open(sys.argv[1]).read().split("\n", 1)[1]
st = json.loads(body)
for s in st["schedules"]:
    print(s["id"], "test_mode=", s["test_mode"], "cancelled=", s["cancelled"], "breaks=", s.get("breaks"))
PY
)"
  echo "EVID: D5 client while the daemon is dead: $($PY "$HERE/rt7lcli.py" call "$RUN2" '{"req":"get_status"}' 2>&1 | tail -2 | tr '\n' ' ' | head -c 140)"
  kill "$GK2" "$GK" 2>/dev/null
  # Restart: the poison is in the SIGNED state; the daemon panics on the same tick again.
  start_daemon "$ST2" "$RUN2"
  P2=$DPID
  sleep 4
  echo "EVID: D5 daemon3 (same signed state reloaded): alive=$(daemon_alive "$P2" && echo yes || echo NO)"
  cp "$FX/daemon-sched-b.log" "$FX/daemon-sched-b2.log" 2>/dev/null
  tail -2 "$FX/daemon-sched-b2.log"
  echo "EVID: D5 client for daemon3 while it lives: $($PY "$HERE/rt7lcli.py" call "$RUN2" '{"req":"get_status"}' 2>&1 | tail -1 | head -c 100)"
  cleanup_daemon "$P2" "$P1" "$MYPID" 2>/dev/null; sleep 1
  rm -rf "$ST2" "$RUN2" "$ST" "$RUN"
  kill_games
  echo "== phase sched done"
  exit 0
fi

# ---------------------------------------------------------------- phase time
if [ "$PHASE" = time ]; then
  setup
  ST=$BASE/rt7l-t-st; RUN=$BASE/rt7l-t-run
  sudo rm -rf "$ST" "$RUN"
  sudo install -d -o root -g root -m 0700 "$ST"
  sudo install -d -o root -g root -m 0755 "$RUN"
  cp /bin/sleep "$FX/game"; chmod 755 "$FX/game"

  DPID_N=on
  sudo env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" LOCKDOWN_DEV_ESCAPE=1 setsid "$DM" run >"$FX/daemon-time-on.log" 2>&1 &
  R1=$!
  for _ in $(seq 1 60); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.5; done
  [ -S "$RUN/lockdown.sock" ] || die "root daemon socket never appeared"
  echo "EVID: T1 root daemon up (sudo pid wrapper $R1)"
  wait_time_ok "$RUN" 90 || die "trusted time never synced"
  send "$RUN" "create list l1" "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":$(list_json l1 block "$FX/game")}}"
  send "$RUN" "start_now l1 5m" '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"rt7l-off"}}'
  "$FX/game" 300 & GK=$!
  sleep 4
  if kill -0 "$GK" 2>/dev/null; then echo "EVID: T1 blocked game, healthy daemon: ALIVE (broken)"; else echo "EVID: T1 blocked game, healthy daemon: killed"; fi
  # The stranger (the VM user, no sudo) against a REAL (non-test) active block now.
  send "$RUN" "stranger protection_off vs a real block" '{"req":"change","change":{"op":"update_settings","settings":{"use_24h":false,"block_task_manager":true,"block_settings":true,"action":"close","notify_block_start":true,"notify_break_start":true,"notify_break_end":true,"notify_block_end":true,"chrome_allowed":[],"protection_on":false}}}'
  send "$RUN" "stranger quit vs a real block" '{"req":"change","change":{"op":"quit"}}'
  send "$RUN" "stranger uninstall vs a real block" '{"req":"change","change":{"op":"uninstall"}}'
  send "$RUN" "cancel_test on a real block (NotTestMode)" '{"req":"change","change":{"op":"cancel_test","id":"rt7l-off"}}'
  send "$RUN" "stranger allow_chrome while blocked" '{"req":"change","change":{"op":"allow_chrome","entry":{"path":"/opt/google/chrome/chrome","name":"chrome"}}}'
  sudo pkill -f 'lockdownd run' 2>/dev/null; sleep 1

  # T2: restart the SAME state with NO network (net namespace): the block must keep
  # enforcing, new blocks must stay refused, uninstall-check must refuse (R22 offline).
  sudo unshare -n sh -c "env LOCKDOWN_STATE_DIR='$ST' LOCKDOWN_RUN_DIR='$RUN' LOCKDOWN_DEV_ESCAPE=1 setsid '$DM' run >'$FX/daemon-time.log' 2>&1 &
for i in \$(seq 1 40); do [ -S '$RUN/lockdown.sock' ] && break; sleep 0.5; done
echo EVID: T2 offline daemon up
sleep 3"
  sleep 2
  echo "EVID: T2 offline status: $(status_of "$RUN" | $PY -c 'import json,sys
st = json.loads(sys.stdin.read())
print("time_ok=", st["time_ok"], "locked=", st["locked"], "enforcing=", st["enforcing_ids"])')"
  "$FX/game" 300 & GK2=$!
  sleep 4
  if kill -0 "$GK2" 2>/dev/null; then echo "EVID: T2 blocked game with NO trusted time: ALIVE (R26 broken)"; else echo "EVID: T2 blocked game with NO trusted time: killed (R26/R27 fail closed)"; fi
  send "$RUN" "start_test offline" '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"t-off"}}'
  send "$RUN" "uninstall offline" '{"req":"change","change":{"op":"uninstall"}}'
  echo "EVID: T2 prerm helper: $(cd / && "$DM" uninstall-check >/dev/null 2>&1; echo "uninstall-check rc=$?")"
  sudo pkill -f 'lockdownd run' 2>/dev/null
  sleep 1
  sudo rm -rf "$ST" "$RUN"
  kill_games
  echo "== phase time done"
  exit 0
fi

die "unknown phase $PHASE (use ipc|sched|time)"
