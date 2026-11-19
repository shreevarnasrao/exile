#!/usr/bin/env bash
# RT9L escape-probe: what does dev_escape actually answer, and what state follows?
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null
PHASE=escape
FX=$ROOT_FIX/$PHASE
ST=/var/lib/lockdown-test/rt9l-$PHASE-state
RUN=/var/lib/lockdown-test/rt9l-$PHASE-run

rm -rf "$FX" "$ST" "$RUN"; install -d "$ST" "$RUN" "$FX"
mkgame "$FX/game" game
start_daemon
wait_time_ok || { kill -9 "$DPID"; exit 1; }
call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[]}}}' >/dev/null
echo "EVID: start test block   -> $(call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"t1"}}')"
echo "EVID: start now block    -> $(call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"n1"}}')"
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: before dev_escape: enforcing=%s" % d["enforcing_ids"])'
echo "EVID: dev_escape raw reply -> $(call '{"req":"dev_escape"}')"
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: after dev_escape: enforcing=%s cancelled in state=%s" % (d["enforcing_ids"],
      [s["id"] for s in d["state"]["schedules"] if s.get("cancelled")]))'
echo "EVID: remove t1 -> $(call '{"req":"change","change":{"op":"remove_schedule","id":"t1"}}' | head -c 80)"
echo "EVID: remove n1 -> $(call '{"req":"change","change":{"op":"remove_schedule","id":"n1"}}' | head -c 80)"
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game after the escape and removals, expect ALIVE (no block)" 8
kill -9 "$GPID" 2>/dev/null
stop_daemon
clean_dirs
echo "== phase escape done"
