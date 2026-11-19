#!/usr/bin/env bash
# RT9L retest-b: RT6W-07/RT7W-01 on Linux. AllowChrome must backfill sha/size so the
# R28 allow is NOT dead: with a BLOCKLIST block active (the R28/R29 rule fires whenever
# any block enforces), an allowed user-writable chrome actually runs. A second
# chrome-named copy at another path is the negative control, and a sha-less ALLOW entry
# is the fail-closed control (an allow entry on a user-writable file matches only by sha).
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null

fresh_dirs
mkgame "$FX/chrome" chrome            # the allowed install (name lane on Linux)
mkgame "$FX/copy/chrome" chrome        # a chrome-named copy at ANOTHER path (not allowed)
mkgame "$FX/victim/other" other       # blocked app, own folder so the R30 rule cannot reach chrome
start_daemon
wait_time_ok || { kill -9 "$DPID"; exit 1; }

echo "EVID: AllowChrome with NO sha256 -> $(call '{"req":"change","change":{"op":"allow_chrome","entry":{"path":"'$FX'/chrome","name":"chrome"}}}' | head -c 60)"
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
e = d["state"]["settings"]["chrome_allowed"]
print("EVID: stored chrome entry: path=%s sha256=%s size=%s (backfilled from the file)" % (e[0]["path"], bool(e[0].get("sha256")), e[0].get("size")))'
echo "EVID: block list lb (victim/other, its own folder) -> $(call '{"req":"change","change":{"op":"create_list","list":{"id":"lb","name":"LB","kind":"block","apps":[{"path":"'$FX'/victim/other","name":"other"}]}}}' | head -c 60)"
echo "EVID: sha-less ALLOW entry for a user-writable file (fail-closed control) -> $(call '{"req":"change","change":{"op":"create_list","list":{"id":"la","name":"LA","kind":"allow","apps":[{"path":"'$FX'/chrome","name":"chrome"}]}}}' | head -c 60)"
echo "EVID: StartNow lb 5 -> $(call '{"req":"change","change":{"op":"start_now","list_id":"lb","minutes":5,"id":"cb1"}}' | head -c 60)"
GPID=""; "$FX/other" 30 & GPID=$!
watch_pid "the blocklisted app while the block runs, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
GPID=""; "$FX/chrome" 30 & GPID=$!
watch_pid "the ALLOWED user-writable chrome under a BLOCKLIST block (R28 + backfilled sha), expect ALIVE" 12
kill -9 "$GPID" 2>/dev/null
GPID=""; "$FX/copy/chrome" 30 & GPID=$!
watch_pid "a chrome-named copy at a path the owner never allowed, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
echo "EVID: allow_chrome while anything is scheduled -> $(call '{"req":"change","change":{"op":"allow_chrome","entry":{"path":"'$FX'/copy/chrome","name":"chrome"}}}' | head -c 90)"
stop_daemon
clean_dirs
echo "== phase retest-b done"
