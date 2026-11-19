#!/usr/bin/env bash
# RT9L sched: breaks live (R9), the RT7L-04 kill latency at a block start,
# future-schedule locks (R18/R20/R22), UntilRestart under the dev cap (R40),
# and the prerm uninstall-check decision table.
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
NOW=$(call '{"req":"get_status"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["trusted_now"])')
UR_START=$((NOW+5000)); BRK_START=$((NOW+3000)); BRK_END=$((NOW+243000))
echo "EVID: AddSchedule UntilRestart in this dev build -> $(call "{\"req\":\"change\",\"change\":{\"op\":\"add_schedule\",\"schedule\":{\"id\":\"ur1\",\"list_id\":\"l1\",\"start\":$UR_START,\"end\":{\"type\":\"until_restart\",\"boot_id\":\"attacker-boot\"}}}}" | head -c 100)"
echo "EVID: AddSchedule with breaks work1/break1, start now+3s, len 240s -> $(call "{\"req\":\"change\",\"change\":{\"op\":\"add_schedule\",\"schedule\":{\"id\":\"brk\",\"list_id\":\"l1\",\"start\":$BRK_START,\"end\":{\"type\":\"at\",\"end\":$BRK_END},\"breaks\":{\"work_min\":1,\"break_min\":1}}}}" | head -c 70)"
T0=$(date +%s)
echo "waiting for the occurrence to start (sleep 9)"; sleep 9
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game in WORK span 1, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
echo "waiting through the break boundary (sleep 55)"; sleep 55
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game in BREAK span, expect ALIVE for the 10 s check" 12
kill -9 "$GPID" 2>/dev/null
wait=$(( T0 + 126 - $(date +%s) )); if [ $wait -lt 2 ]; then wait=2; fi
echo "waiting into work span 2 (sleep $wait)"; sleep "$wait"
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game in WORK span 2 (after the break), expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
s = [x for x in d["state"]["schedules"] if x["id"] == "brk"][0]
print("EVID: brk end-start=%s ms (must be 240000; the end never moves)" % (s["end"]["end"] - s["start"]))'
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
echo "EVID: remove_schedule brk after the cancel -> $(call '{"req":"change","change":{"op":"remove_schedule","id":"brk"}}' | head -c 70)"
echo "EVID: remove_schedule brk AGAIN -> $(call '{"req":"change","change":{"op":"remove_schedule","id":"brk"}}' | head -c 70)"

echo "---- future schedule locks (R18/R20/R22) and the start-latency check (RT7L-04)"
FX="$FX" RUN="$RUN" python3 - <<'PY'
import json, os, subprocess, time
run = os.environ["RUN"]
fx = os.environ["FX"]
def call(line):
    return subprocess.run(["python3", "/tmp/rt9lcli.py", run, "--line", line],
                          capture_output=True, text=True).stdout.strip()
def say(l, r): print("EVID: %s -> %s" % (l, r[:110]))
e = {"path": fx + "/game", "name": "game"}
say("create block list l2", call(json.dumps({"req": "change", "change": {"op": "create_list", "list": {"id": "l2", "name": "F", "kind": "block", "apps": [dict(e)]}}})))
now = json.loads(call('{"req":"get_status"}'))["trusted_now"]
say("add a block starting in 5.5 s", call(json.dumps({"req": "change", "change": {"op": "add_schedule", "schedule": {"id": "lat", "list_id": "l2", "start": now + 5500, "end": {"type": "at", "end": now + 305500}}}})))
time.sleep(4.2)
spawned = time.time()
p = subprocess.Popen([fx + "/game", "30"])
t0 = time.time()
while time.time() - t0 < 8:
    if p.poll() is not None: break
    time.sleep(0.05)
if p.poll() is None:
    print("EVID: RT7L-04 pre-start game ALIVE after 8 s (block start at +5.5 s): NOT killed in time")
    p.kill()
else:
    since_start = time.time() - t0 - (5.5 - 4.2)
    print("EVID: RT7L-04 pre-start game KILLED; about %.1f s after the block start (budget: 1 s)" % since_start)
say("cancel the latency block (dev escape)", call('{"req":"change","change":{"op":"dev_escape"}}'))
say("remove it", call(json.dumps({"req": "change", "change": {"op": "remove_schedule", "id": "lat"}})))
say("remove it again", call(json.dumps({"req": "change", "change": {"op": "remove_schedule", "id": "lat"}})))
now = json.loads(call('{"req":"get_status"}'))["trusted_now"]
say("future schedule on l2", call(json.dumps({"req": "change", "change": {"op": "add_schedule", "schedule": {"id": "fut", "list_id": "l2", "start": now + 150000, "end": {"type": "at", "end": now + 400000}}}})))
say("delete_list l2 while future-scheduled", call(json.dumps({"req": "change", "change": {"op": "delete_list", "id": "l2"}})))
say("update_list l2 emptied", call(json.dumps({"req": "change", "change": {"op": "update_list", "list": {"id": "l2", "name": "F", "kind": "block", "apps": []}}}})
)
e2 = {"path": fx + "/extra", "name": "extra"}
say("update_list l2 strict add", call(json.dumps({"req": "change", "change": {"op": "update_list", "list": {"id": "l2", "name": "F", "kind": "block", "apps": [dict(e), e2]}}}})))
say("remove_schedule of the future schedule", call(json.dumps({"req": "change", "change": {"op": "remove_schedule", "id": "fut"}})))
say("prerm ready: remove_schedule after cancel", call('{"req":"change","change":{"op":"dev_escape"}}'))
say("remove_schedule fut after the cancel", call(json.dumps({"req":"change","change":{"op":"remove_schedule","id":"fut"}})))
say("delete_list l2 after the schedule is gone", call(json.dumps({"req":"change","change":{"op":"delete_list","id":"l2"}})))
PY

echo "---- the prerm uninstall-check decision table"
call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"uc1"}}' >/dev/null
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" timeout 10 "$DM" uninstall-check >/dev/null 2>&1
echo "EVID: uninstall-check while LOCKED -> exit $?"
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
sleep 1
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" timeout 10 "$DM" uninstall-check >/dev/null 2>&1
echo "EVID: uninstall-check while UNLOCKED -> exit $?"
stop_daemon
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" timeout 10 "$DM" uninstall-check >/dev/null 2>&1
echo "EVID: uninstall-check with the daemon DOWN, state files PRESENT -> exit $?"
if [ -e "$ST/state.lds" ] || [ -e "$ST/state.bak.lds" ]; then
  echo "EVID: prerm 4-branch: a state file exists -> the removal stays refused (by design)"
fi
clean_dirs
fresh_dirs
env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/d2.log" 2>&1 &
DPID=$!
sleep 2
stop_daemon
if [ ! -e "$ST/state.lds" ] && [ ! -e "$ST/state.bak.lds" ]; then
  env LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" timeout 10 "$DM" uninstall-check >/dev/null 2>&1
  echo "EVID: uninstall-check with the daemon DOWN and NO state file -> exit $? (prerm allows: nothing enforced can be lost)"
fi
stop_daemon
clean_dirs
echo "== phase sched done"
