#!/usr/bin/env bash
# RT9L state: a ROOT daemon with the production layout. nobody vs the state dir;
# the stranger API battery (every loosening change must fail); rollback semantics;
# both-copies corruption -> tampered, with CancelTest accepted (RT7L-03).
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null

fresh_dirs_nostate
mkgame "$FX/game" game
mkgame "$FX/strangerapp" strangerapp
mkgame "$FX/ide" ide
start_daemon_root
wait_time_ok || { stop_daemon; exit 1; }

echo "EVID: nobody reads the token: $(sudo -n -u nobody cat "$RUN/token" >/dev/null 2>&1 && echo OK || echo denied) (known limit RT1-05)"
echo "---- nobody vs the state dir (every attempt must fail)"
for c in "ls $ST" "cat $ST/state.lds" "sh -c 'printf x >> $ST/state.lds'" "rm $ST/state.lds" "sh -c 'mv $ST/state.lds $ST/state.bak.lds'" "sh -c 'cp $ST/state.lds $ST/out'" "rm $ST/key" "ls -a $ST"; do
  r=$(sudo -n -u nobody sh -c "$c" 2>&1 | tail -1)
  echo "EVID: nobody '$c' -> ${r:-NO OUTPUT}"
done

echo "---- the stranger drives the API while a live block runs"
call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[{"path":"'$FX'/ide","name":"ide"}]}}}' >/dev/null
echo "EVID: StartNow by the owner -> $(call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"sb1"}}' | head -c 60)"
S() { sudo -n -u nobody python3 "$PA" "$RUN" --line "$1" 2>&1 | head -c 120; }
echo "EVID: stranger protection_off -> $(S '{"req":"change","change":{"op":"update_settings","settings":{"use_24h":false,"block_task_manager":true,"block_settings":true,"action":"close","notify_block_start":true,"notify_break_start":true,"notify_break_end":true,"notify_block_end":true,"chrome_allowed":[],"protection_on":false}}}')"
echo "EVID: stranger quit -> $(S '{"req":"change","change":{"op":"quit"}}')"
echo "EVID: stranger uninstall -> $(S '{"req":"change","change":{"op":"uninstall"}}')"
echo "EVID: stranger cancel_test on sb1 (non-test) -> $(S '{"req":"change","change":{"op":"cancel_test","id":"sb1"}}')"
echo "EVID: stranger remove_schedule sb1 -> $(S '{"req":"change","change":{"op":"remove_schedule","id":"sb1"}}')"
echo "EVID: stranger delete_list l1 -> $(S '{"req":"change","change":{"op":"delete_list","id":"l1"}}')"
echo "EVID: stranger clears the allow list -> $(S '{"req":"change","change":{"op":"update_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[]}}}')"
echo "EVID: stranger kind swap -> $(S '{"req":"change","change":{"op":"update_list","list":{"id":"l1","name":"L1","kind":"block","apps":[{"path":"'$FX'/ide","name":"ide"}]}}}')"
echo "EVID: stranger allow_chrome while locked -> $(S '{"req":"change","change":{"op":"allow_chrome","entry":{"path":"/opt/google/chrome/chrome","name":"chrome"}}}')"
echo "EVID: stranger create_list (stricter, by design ok) -> $(S '{"req":"change","change":{"op":"create_list","list":{"id":"lx","name":"S","kind":"block","apps":[]}}}' | head -c 60)"
GPID=""; "$FX/strangerapp" 30 & GPID=$!
watch_pid "non-listed app under the live block, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null

echo "---- rollback semantics (root-only file moves; the generation guard decides)"
sudo -n cp "$ST/state.lds" /tmp/rt9l-A.lds
genA=$(call '{"req":"get_status"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["state"]["generation"])')
call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"sb2"}}' >/dev/null
sudo -n cp "$ST/state.lds" /tmp/rt9l-B.lds
genB=$(call '{"req":"get_status"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["state"]["generation"])')
echo "EVID: sealed generations A=$genA B=$genB (B must be greater)"
stop_daemon
sudo -n sh -c "cp /tmp/rt9l-A.lds '$ST/state.lds' && cp /tmp/rt9l-A.lds '$ST/state.bak.lds'"
start_daemon_root
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: both copies rolled back to A: gen=%s locked=%s enforcing=%s (root can roll back; a normal user cannot)" % (d["state"]["generation"], d["locked"], d["enforcing_ids"]))'
stop_daemon
sudo -n sh -c "cp /tmp/rt9l-A.lds '$ST/state.lds'"
start_daemon_root
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: primary rolled back to A, backup stays at B: gen=%s locked=%s enforcing=%s (the backup generation wins; a single-copy rollback is defeated)" % (d["state"]["generation"], d["locked"], d["enforcing_ids"]))'
GPID=""; "$FX/strangerapp" 30 & GPID=$!
watch_pid "non-listed app under the recovered state, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null

echo "---- both copies corrupted: tampered start, CancelTest accepted (RT7L-03)"
stop_daemon
sudo -n env STDIR="$ST" python3 - <<'PY'
import os
d = os.environ["STDIR"]
for name in ("state.lds", "state.bak.lds"):
    p = "%s/%s" % (d, name)
    b = bytearray(open(p, "rb").read())
    b[b.index(b"\n") + 1] ^= 1
    open(p, "wb").write(bytes(b))
print("EVID: both state copies corrupted (root step)")
PY
start_daemon_root
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: after corruption: tampered=%s locked=%s" % (d["tampered"], d["locked"]))'
echo "EVID: create_list while tampered -> $(call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[]}}}' | head -c 60)"
echo "EVID: start_test while tampered -> $(call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"tt1"}}' | head -c 60)"
echo "EVID: cancel_test while tampered (RT7L-03 re-test) -> $(call '{"req":"change","change":{"op":"cancel_test","id":"tt1"}}' | head -c 80)"
echo "EVID: protection_off while tampered -> $(call '{"req":"change","change":{"op":"update_settings","settings":{"use_24h":false,"block_task_manager":true,"block_settings":true,"action":"close","notify_block_start":true,"notify_break_start":true,"notify_break_end":true,"notify_block_end":true,"chrome_allowed":[],"protection_on":false}}}' | head -c 110)"
stop_daemon
clean_dirs
echo "== phase state done"
