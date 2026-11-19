#!/usr/bin/env bash
# RT9L sched3: the true uninstall-check exit-0 row. Sched2 showed exit 3 after dev_escape,
# which is correct: a future schedule (not started) survives the escape and keeps is_locked
# true. This run holds ONLY a young start_now block, which the escape cancels, so the next
# uninstall-check must be 0 (nothing may enforce). Also records locked before/after.
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null
PHASE=sched3
FX=$ROOT_FIX/$PHASE
ST=/var/lib/lockdown-test/rt9l-$PHASE-state
RUN=/var/lib/lockdown-test/rt9l-$PHASE-run

rm -rf "$FX" "$ST" "$RUN"; install -d "$ST" "$RUN" "$FX"
mkgame "$FX/game" game
start_daemon
wait_time_ok || { kill -9 "$DPID"; exit 1; }

echo "---- prerm uninstall-check: nothing pending after the escape"
call '{"req":"change","change":{"op":"create_list","list":{"id":"lb","name":"LB","kind":"block","apps":[{"path":"'"$FX"'/game","name":"game"}]}}}' >/dev/null
r=$(call '{"req":"change","change":{"op":"start_now","list_id":"lb","minutes":5,"id":"sb1"}}')
echo "EVID: start_now sb1 reply -> ${r:0:80}"
call '{"req":"get_status"}' | grep -o '"locked":[a-z]*' | head -1 | sed 's/^/EVID: daemon /;s/$/ with the block live/'
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" timeout 10 "$DM" uninstall-check >/dev/null 2>&1
echo "EVID: uninstall-check with a live young block -> exit $? (row 3)"
r=$(call '{"req":"dev_escape"}')
echo "EVID: dev escape reply -> ${r:0:80}"
call '{"req":"get_status"}' | grep -o '"locked":[a-z]*' | head -1 | sed 's/^/EVID: daemon /;s/$/ after the dev escape/'
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" timeout 10 "$DM" uninstall-check >/dev/null 2>&1
echo "EVID: uninstall-check with nothing left that may enforce -> exit $? (row 0)"
stop_daemon
clean_dirs
echo "== phase sched3 done"
