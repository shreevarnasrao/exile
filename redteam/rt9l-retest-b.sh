#!/usr/bin/env bash
# RT9L retest-b: RT6W-07/RT7W-01 on Linux. AllowChrome must backfill sha/size, so a
# user-writable allowed chrome actually runs under any active block (R28 + R43).
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null

fresh_dirs
mkgame "$FX/chrome" chrome
mkgame "$FX/chrome2" chrome2
mkgame "$FX/stranger" stranger
start_daemon
wait_time_ok || { kill -9 "$DPID"; exit 1; }

echo "EVID: AllowChrome with NO sha256 -> $(call '{"req":"change","change":{"op":"allow_chrome","entry":{"path":"'$FX'/chrome","name":"chrome"}}}' | head -c 60)"
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
e = d["state"]["settings"]["chrome_allowed"]
print("EVID: stored chrome entry: path=%s sha256=%s size=%s" % (e[0]["path"], bool(e[0].get("sha256")), e[0].get("size")))'
echo "EVID: allow list l1 -> $(call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[{"path":"'$FX'/chrome2","name":"chrome2"}]}}}' | head -c 60)"
echo "EVID: StartNow 5 -> $(call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"cb1"}}' | head -c 60)"
GPID=""; "$FX/chrome" 30 & GPID=$!
watch_pid "allowed user-writable chrome (name lane + backfilled sha) under the block, expect ALIVE" 12
kill -9 "$GPID" 2>/dev/null
GPID=""; "$FX/chrome2" 30 & GPID=$!
watch_pid "chrome2, on the allow list, expect ALIVE" 12
kill -9 "$GPID" 2>/dev/null
GPID=""; "$FX/stranger" 30 & GPID=$!
watch_pid "non-listed app under the allowlist, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
stop_daemon
clean_dirs
echo "== phase retest-b done"
