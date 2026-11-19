#!/usr/bin/env bash
# rt7l round 2: (R1) corrected strict-add check on an in-use list,
# (R2) the breaks-overflow poison survives a daemon restart and keeps the
#      enforcement dead (crash loop across restarts),
# (R3) the poison can be planted while trusted time is unknown,
# (R4) first-kill latency for a block that starts a few seconds out.
# Usage: bash redteam/rt7lround2.sh <lockdownd-path>
set -u
DM=$1
BASE=/var/lib/lockdown-test
FX=$BASE/fixtures/rt7l
HERE=$(cd "$(dirname "$0")" && pwd)
PY=python3

die() { echo "EVID: FATAL $*"; exit 1; }
[ -x "$DM" ] || die "daemon binary missing: $DM"

DPID_N=0
start_daemon() { # $1 state dir, $2 run dir
  env LOCKDOWN_STATE_DIR="$1" LOCKDOWN_RUN_DIR="$2" LOCKDOWN_DEV_ESCAPE=1 \
    setsid "$DM" run >"$FX/daemon-r2-${DPID_N}.log" 2>&1 &
  DPID=$!
  for _ in $(seq 1 60); do [ -S "$2/lockdown.sock" ] && return 0; sleep 0.5; done
  die "socket never appeared in $2"
}
daemon_alive() { kill -0 "$1" 2>/dev/null; }
send() { echo "EVID: $2 <= $($PY "$HERE/rt7lcli.py" call "$1" "$3" 2>&1 | tail -1 | head -c 140)"; }
entry_json() { # $1 path
  $PY - "$1" <<'PY'
import hashlib, json, os, sys
p = sys.argv[1]
h = hashlib.sha256(open(p, "rb").read()).hexdigest()
print(json.dumps({"path": p, "name": os.path.basename(p), "sha256": h, "size": os.path.getsize(p)}))
PY
}
list_json() { echo "{\"id\":\"$1\",\"name\":\"$1\",\"kind\":\"$2\",\"apps\":[$(entry_json "$3")]}"; }
clk_ms() { $PY -c 'import time; print(int(time.time()*1000))'; }
wait_time_ok() {
  local end=$(( $(date +%s) + $2 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    if $PY "$HERE/rt7lcli.py" call "$1" '{"req":"get_status"}' 2>/dev/null | tail -1 | grep -q '"time_ok":true'; then return 0; fi
    sleep 2
  done
  return 1
}
kill_games() { pkill -f "$FX/game" 2>/dev/null; }

sudo install -d -o "$(id -u)" "$(id -g)" "$BASE" "$BASE/fixtures" 2>/dev/null || true
rm -rf "$FX"; mkdir -p "$FX"
pkill -u "$(id -u)" -f 'lockdownd run' 2>/dev/null || true
sleep 0.5
cp /bin/sleep "$FX/game"; cp /bin/sleep "$FX/game2"; chmod 755 "$FX/game" "$FX/game2"
ST=$BASE/rt7l-r2-st; RUN=$BASE/rt7l-r2-run
rm -rf "$ST" "$RUN"; mkdir -p "$ST" "$RUN"

# --- R3 first: plant the poison BEFORE the first trusted-time sync lands.
DPID_N=1
start_daemon "$ST" "$RUN"
P1=$DPID
echo "EVID: R3 daemon1 pid=$P1 (fresh, no anchor yet)"
echo "EVID: R3 time_ok right now: $($PY "$HERE/rt7lcli.py" call "$RUN" '{"req":"get_status"}' 2>/dev/null | tail -1 | grep -o '"time_ok":[a-z]*')"
send "$RUN" "R3 create list ph1" "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":$(list_json ph1 block "$FX/game")}}"
NOW=$(clk_ms)
POISON=$(printf '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"rt7l-poison","list_id":"ph1","start":%s,"end":{"type":"at","end":%s},"breaks":{"work_min":1,"break_min":4294967295},"test_mode":false,"cancelled":false}}}' "$((NOW+2000))" "$((NOW+270000))")
send "$RUN" "R3 plant poison with NO trusted time" "$POISON"
sleep 3
if daemon_alive "$P1"; then
  echo "EVID: R3 daemon1 still alive pre-sync (expected: no anchor, no break_at call)"
  echo "EVID: R3 waiting for the first time sync..."
  for i in $(seq 1 40); do
    if ! daemon_alive "$P1"; then echo "EVID: R3 daemon1 DIED at ~$((i*2)) s into sync-wait (time arrived, tick hit the poison)"; break; fi
    sleep 2
  done
else
  echo "EVID: R3 daemon1 died BEFORE any sync (unexpected)"
fi
tail -3 "$FX/daemon-r2-1.log"
"$FX/game" 300 & GK=$!
sleep 5
if kill -0 "$GK" 2>/dev/null; then echo "EVID: R3 blocked game while daemon1 dead: ALIVE (fail open)"; else echo "EVID: R3 blocked game while daemon1 dead: killed (unexpected)"; fi
kill "$GK" 2>/dev/null

# --- R2: restart the same signed state; the poison reloads and the panic repeats.
DPID_N=2
start_daemon "$ST" "$RUN"
P2=$DPID
echo "EVID: R2 daemon2 pid=$P2 reloaded the signed state"
sleep 2
wait_time_ok "$RUN" 75 || true
sleep 4
if daemon_alive "$P2"; then echo "EVID: R2 daemon2 alive after the resync window (unexpected)"; else echo "EVID: R2 daemon2 DEAD after the reload + resync (crash loop)"; fi
tail -3 "$FX/daemon-r2-2.log"
"$FX/game" 300 & GK2=$!
sleep 5
if kill -0 "$GK2" 2>/dev/null; then echo "EVID: R2 blocked game while daemon2 dead: ALIVE (fail open persists)"; else echo "EVID: R2 blocked game while daemon2 dead: killed (unexpected)"; fi
kill "$GK2" "$GK" 2>/dev/null

# --- R1: the corrected stricter-add on an in-use list (needs a live daemon).
cleanup=1; kill -- "-$P2" 2>/dev/null; kill "$P2" 2>/dev/null; sleep 1
rm -rf "$ST" "$RUN"; mkdir -p "$ST" "$RUN"
DPID_N=3
start_daemon "$ST" "$RUN"
P3=$DPID
wait_time_ok "$RUN" 90 || die "trusted time never synced (daemon3)"
send "$RUN" "R1 create list l1" "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":$(list_json l1 block "$FX/game")}}"
send "$RUN" "R1 start_test l1 5m" '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"r2-t1"}}'
G2ENTRY=$(entry_json "$FX/game2")
send "$RUN" "R1 strict add in-use list (ok expected)" "{\"req\":\"change\",\"change\":{\"op\":\"update_list\",\"list\":{\"id\":\"l1\",\"name\":\"l1\",\"kind\":\"block\",\"apps\":[$(entry_json "$FX/game")],$G2ENTRY}}}"
send "$RUN" "R1 loosen in-use again (refused)" '{"req":"change","change":{"op":"update_list","list":{"id":"l1","name":"l1","kind":"block","apps":[]}}}'
send "$RUN" "R1 cancel test (cleanup)" '{"req":"change","change":{"op":"cancel_test","id":"r2-t1"}}'

# --- R4: first-kill latency for a block that starts in ~4 s (idle cadence gap).
NOW=$(clk_ms)
S4=$(printf '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"r2-timing","list_id":"l1","start":%s,"end":{"type":"at","end":%s},"breaks":null,"test_mode":false,"cancelled":false}}}' "$((NOW+4000))" "$((NOW+264000))")
send "$RUN" "R4 add schedule starting in 4 s" "$S4"
sleep 1.5
"$FX/game" 60 & G4=$!
T0=$(date +%s)
for i in $(seq 1 40); do kill -0 "$G4" 2>/dev/null || break; sleep 0.25; done
T1=$(date +%s)
if kill -0 "$G4" 2>/dev/null; then echo "EVID: R4 game alive 10 s after the block start (latency > 10 s)"; else echo "EVID: R4 game killed $((T1-T0)) s after THIS spawn (started 1.5 s before the block; R12 budget is 1 s)"; fi
kill "$G4" 2>/dev/null
kill -- "-$P3" 2>/dev/null; kill "$P3" 2>/dev/null; sleep 1
rm -rf "$ST" "$RUN"
kill_games
echo "== round 2 done"
