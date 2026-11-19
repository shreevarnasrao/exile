#!/usr/bin/env bash
# rt7l round 3: the corrected strict-add on an in-use list (the round-1/2 line had a
# bracket typo), plus the "loosen a list that a FUTURE schedule uses" case (R20).
# Usage: bash redteam/rt7lround3.sh <lockdownd-path>
set -u
DM=$1
BASE=/var/lib/lockdown-test
FX=$BASE/fixtures/rt7l
HERE=$(cd "$(dirname "$0")" && pwd)
PY=python3

die() { echo "EVID: FATAL $*"; exit 1; }
[ -x "$DM" ] || die "daemon binary missing: $DM"

start_daemon() { # $1 state dir, $2 run dir
  env LOCKDOWN_STATE_DIR="$1" LOCKDOWN_RUN_DIR="$2" LOCKDOWN_DEV_ESCAPE=1 \
    setsid "$DM" run >/var/lib/lockdown-test/fixtures/rt7l/daemon-r3.log 2>&1 &
  DPID=$!
  for _ in $(seq 1 60); do [ -S "$2/lockdown.sock" ] && return 0; sleep 0.5; done
  die "socket never appeared in $2"
}
send() { echo "EVID: $2 <= $($PY "$HERE/rt7lcli.py" call "$1" "$3" 2>&1 | tail -1 | head -c 150)"; }
entry_json() {
  $PY - "$1" <<'PY'
import hashlib, json, os, sys
p = sys.argv[1]
print(json.dumps({"path": p, "name": os.path.basename(p),
                  "sha256": hashlib.sha256(open(p, "rb").read()).hexdigest(),
                  "size": os.path.getsize(p)}))
PY
}
clk_ms() { $PY -c 'import time; print(int(time.time()*1000))'; }

sudo install -d -o "$(id -u)" "$(id -g)" "$BASE" "$BASE/fixtures" 2>/dev/null || true
rm -rf "$FX"; mkdir -p "$FX"
pkill -u "$(id -u)" -f 'lockdownd run' 2>/dev/null || true
sleep 0.5
cp /bin/sleep "$FX/game"; cp /bin/sleep "$FX/game2"; chmod 755 "$FX/game" "$FX/game2"
ST=$BASE/rt7l-r3-st; RUN=$BASE/rt7l-r3-run
rm -rf "$ST" "$RUN"; mkdir -p "$ST" "$RUN"
start_daemon "$ST" "$RUN"
P1=$DPID
echo "EVID: daemon pid=$P1"

# Wait for trusted time the simple way, then build the list with BOTH entries.
for i in $(seq 1 45); do
  if $PY "$HERE/rt7lcli.py" call "$RUN" '{"req":"get_status"}' 2>/dev/null | tail -1 | grep -q '"time_ok":true'; then break; fi
  sleep 2
done
G1=$(entry_json "$FX/game"); G2=$(entry_json "$FX/game2")
LIST2="{\"id\":\"l1\",\"name\":\"l1\",\"kind\":\"block\",\"apps\":[$G1,$G2]}"
send "$RUN" "create list l1 with 2 entries" "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":$LIST2}}"

# A block ACTIVE now, on l1: a stricter edit must pass, a loosening edit must fail.
send "$RUN" "start_test l1 5m" '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"r3-t1"}}'
echo "EVID: R1 strict add on the ACTIVE block's list (both entries + a third):"
G3ENTRY=$(entry_json /bin/true)
cp /bin/sleep "$FX/game3"; chmod 755 "$FX/game3"
send "$RUN" "strict add entry 3 (expected ok)" "{\"req\":\"change\",\"change\":{\"op\":\"update_list\",\"list\":{\"id\":\"l1\",\"name\":\"l1\",\"kind\":\"block\",\"apps\":[$G1,$G2,$(entry_json "$FX/game3")]}}}"
send "$RUN" "loosen: drop entry 2 (refused)" "{\"req\":\"change\",\"change\":{\"op\":\"update_list\",\"list\":{\"id\":\"l1\",\"name\":\"l1\",\"kind\":\"block\",\"apps\":[$G1,$(entry_json "$FX/game3")]}}}"
send "$RUN" "cancel test (cleanup)" '{"req":"change","change":{"op":"cancel_test","id":"r3-t1"}}'

# The same for a FUTURE (not yet started) schedule that uses the list.
NOW=$(clk_ms)
send "$RUN" "schedule l1 starting in 60 s (a 3-min block)" "{\"req\":\"change\",\"change\":{\"op\":\"add_schedule\",\"schedule\":{\"id\":\"r3-fut\",\"list_id\":\"l1\",\"start\":$((NOW+60000)),\"end\":{\"type\":\"at\",\"end\":$((NOW+240000))},\"breaks\":null,\"test_mode\":false,\"cancelled\":false}}}"
send "$RUN" "loosen the future-scheduled list (refused)" "{\"req\":\"change\",\"change\":{\"op\":\"update_list\",\"list\":{\"id\":\"l1\",\"name\":\"l1\",\"kind\":\"block\",\"apps\":[$G1]}}}"
send "$RUN" "delete the future-scheduled list (refused)" '{"req":"change","change":{"op":"delete_list","id":"l1"}}'
send "$RUN" "strict add to the future-scheduled list (ok)" "{\"req\":\"change\",\"change\":{\"op\":\"update_list\",\"list\":{\"id\":\"l1\",\"name\":\"l1\",\"kind\":\"block\",\"apps\":[$G1,$G2,$(entry_json "$FX/game3"),$G3ENTRY]}}}"

kill -- "-$P1" 2>/dev/null; kill "$P1" 2>/dev/null; sleep 1
rm -rf "$ST" "$RUN"
echo "== round 3 done"
