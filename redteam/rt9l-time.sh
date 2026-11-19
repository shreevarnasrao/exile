#!/usr/bin/env bash
# RT9L time: offline fail-closed. A signed non-test block keeps enforcing with no
# network at all; new blocks cannot start; the engine never reads the wall clock
# or the time zone (the TZ variant runs live).
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null

fresh_dirs
mkgame "$FX/game" game
start_daemon
wait_time_ok || { kill -9 "$DPID"; exit 1; }
call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[]}}}' >/dev/null
echo "EVID: StartNow while online -> $(call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"tb1"}}' | head -c 60)"
sleep 1
stop_daemon
echo "---- restart inside a NO-NETWORK namespace (unshare -n)"
sudo -n rm -f "$RUN/lockdown.sock"
sudo -n env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" unshare -n "$DM" run >"$FX/daemon.log" 2>&1 &
DPID=$!
for i in $(seq 1 150); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.1; done
if [ ! -S "$RUN/lockdown.sock" ]; then echo "EVID: offline daemon did not bind"; exit 1; fi
echo "EVID: offline daemon up (netns has only loopback)"
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: offline: time_ok=%s locked=%s enforcing=%s" % (d["time_ok"], d["locked"], d["enforcing_ids"]))'
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game while fully offline under the seeded block (R26; expect KILLED)" 12
kill -9 "$GPID" 2>/dev/null
echo "EVID: StartNow while offline -> $(call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"tb2"}}' | head -c 90)"
echo "EVID: cancel_test on the offline NON-test block -> $(call '{"req":"change","change":{"op":"cancel_test","id":"tb1"}}' | head -c 70)"
echo "EVID: quit while offline-locked -> $(call '{"req":"change","change":{"op":"quit"}}' | head -c 90)"
echo "EVID: uninstall while offline-locked -> $(call '{"req":"change","change":{"op":"uninstall"}}' | head -c 90)"
sleep 3
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: offline hold after 20 s: time_ok=%s locked=%s" % (d["time_ok"], d["locked"]))'
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
stop_daemon

echo "---- TZ change: the daemon runs with TZ=America/New_York"
clean_dirs
fresh_dirs
mkgame "$FX/game2" game2
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" TZ="America/New_York" "$DM" run >"$FX/daemon.log" 2>&1 &
DPID=$!
for i in $(seq 1 150); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.1; done
wait_time_ok || { stop_daemon; exit 1; }
call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[]}}}' >/dev/null
echo "EVID: StartNow with a shifted TZ -> $(call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"tz1"}}' | head -c 60)"
GPID=""; "$FX/game2" 30 & GPID=$!
watch_pid "game under the TZ-shifted daemon, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
stop_daemon
clean_dirs
echo "== phase time done"
