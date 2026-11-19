#!/usr/bin/env bash
# RT9L sched2: the pieces the first sched run lost to a probe bug (dev_escape sent as a
# change op instead of a top-level request) and a python paren slip:
# the RT7L-04 start-latency check, the future-schedule lock battery (R18/R20/R22),
# and the prerm uninstall-check UNLOCKED row.
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null
PHASE=sched2
FX=$ROOT_FIX/$PHASE
ST=/var/lib/lockdown-test/rt9l-$PHASE-state
RUN=/var/lib/lockdown-test/rt9l-$PHASE-run

rm -rf "$FX" "$ST" "$RUN"; install -d "$ST" "$RUN" "$FX"
mkgame "$FX/game" game
start_daemon
wait_time_ok || { kill -9 "$DPID"; exit 1; }
call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[]}}}' >/dev/null

echo "---- RT7L-04: the first kill after a block that starts 5.5 s out"
FX="$FX" RUN="$RUN" python3 - <<'PY'
import json, os, subprocess, time
run = os.environ["RUN"]
fx = os.environ["FX"]
def call(line):
    return subprocess.run(["python3", "/tmp/rt9lcli.py", run, "--line", line],
                          capture_output=True, text=True).stdout.strip()
def say(l, r): print("EVID: %s -> %s" % (l, r[:110]))
e = {"path": fx + "/game", "name": "game"}
say("create block list l2 (game)", call(json.dumps({"req": "change", "change": {"op": "create_list", "list": {"id": "l2", "name": "F", "kind": "block", "apps": [dict(e)]}}})))
now = json.loads(call('{"req":"get_status"}'))["status"]["trusted_now"]
start = now + 5500
say("add a block starting in 5.5 s", call(json.dumps({"req": "change", "change": {"op": "add_schedule", "schedule": {"id": "lat", "list_id": "l2", "start": start, "end": {"type": "at", "end": start + 300000}}}})))
time.sleep(4.2)
p = subprocess.Popen([fx + "/game", "30"], stdout=subprocess.DEVNULL)
t0 = time.time()
while time.time() - t0 < 8:
    if p.poll() is not None: break
    time.sleep(0.05)
elapsed_since_start = time.time() - t0 - (5.5 - 4.2)
if p.poll() is None:
    print("EVID: RT7L-04 pre-start game ALIVE after 8 s: NOT killed (budget 1 s breached)")
    p.kill()
else:
    print("EVID: RT7L-04 pre-start game KILLED; about %.1f s after the block began (budget: 1 s, tick 0.5 s)" % elapsed_since_start)
print("---- future schedule locks (R18/R20/R22)")
now = json.loads(call('{"req":"get_status"}'))["status"]["trusted_now"]
say("future schedule on l2 (start +150 s)", call(json.dumps({"req": "change", "change": {"op": "add_schedule", "schedule": {"id": "fut", "list_id": "l2", "start": now + 150000, "end": {"type": "at", "end": now + 400000}}}})))
say("delete_list l2 while future-scheduled", call(json.dumps({"req": "change", "change": {"op": "delete_list", "id": "l2"}})))
say("update_list l2 emptied", call(json.dumps({"req": "change", "change": {"op": "update_list", "list": {"id": "l2", "name": "F", "kind": "block", "apps": []}}})))
e2 = {"path": fx + "/extra", "name": "extra"}
say("update_list l2 strict add", call(json.dumps({"req": "change", "change": {"op": "update_list", "list": {"id": "l2", "name": "F", "kind": "block", "apps": [dict(e), e2]}}})))
say("remove_schedule of the future schedule", call(json.dumps({"req": "change", "change": {"op": "remove_schedule", "id": "fut"}})))
s = call('{"req":"dev_escape"}')
say("dev escape (top level)", s)
say("remove lat after escape", call(json.dumps({"req": "change", "change": {"op": "remove_schedule", "id": "lat"}})))
say("remove lat twice", call(json.dumps({"req": "change", "change": {"op": "remove_schedule", "id": "lat"}})))
say("remove fut after escape", call(json.dumps({"req": "change", "change": {"op": "remove_schedule", "id": "fut"}})))
PY

echo "---- prerm uninstall-check, the missing row: UNLOCKED must exit 0"
call '{"req":"change","change":{"op":"create_list","list":{"id":"lb","name":"LB","kind":"block","apps":[{"path":"'"$FX"'/game","name":"game"}]}}}' >/dev/null
r=$(call '{"req":"change","change":{"op":"start_now","list_id":"lb","minutes":5,"id":"uc1"}}')
echo "EVID: relock start_now lb reply -> ${r:0:80}"
call '{"req":"get_status"}' | grep -o '"locked":[a-z]*' | head -1 | sed 's/^/EVID: daemon /;s/$/ at uninstall-check time/'
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" timeout 10 "$DM" uninstall-check >/dev/null 2>&1
echo "EVID: uninstall-check while LOCKED -> exit $?"
r=$(call '{"req":"dev_escape"}')
echo "EVID: dev escape raw reply -> $r"
sleep 1
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" timeout 10 "$DM" uninstall-check >/dev/null 2>&1
echo "EVID: uninstall-check while UNLOCKED -> exit $? (prerm row 0)"
stop_daemon
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" timeout 10 "$DM" uninstall-check >/dev/null 2>&1
echo "EVID: uninstall-check daemon-down, state PRESENT -> exit $? (prerm then refuses by the state file)"
clean_dirs
echo "== phase sched2 done"
