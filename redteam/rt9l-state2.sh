#!/usr/bin/env bash
# RT9L state2: the two state pieces whose first run staged wrong:
# (a) the generation-guard pick with a correct A(no block)/B(block) pair;
# (b) CancelTest while tampered, with trusted time SYNCED first (RT7L-03 live).
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null
PHASE=state2
FX=$ROOT_FIX/$PHASE
ST=/var/lib/lockdown-test/rt9l-$PHASE-state
RUN=/var/lib/lockdown-test/rt9l-$PHASE-run

rm -rf "$FX"; sudo -n rm -rf "$ST" "$RUN" 2>/dev/null
install -d "$FX"
mkgame "$FX/strangerapp" strangerapp
mkgame "$FX/ide" ide

echo "---- (a) generation guard: rollback needs root, and a single-copy rollback loses"
start_daemon_root
wait_time_ok || { stop_daemon; exit 1; }
call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[{"path":"'$FX'/ide","name":"ide"}]}}}' >/dev/null
sudo -n cp "$ST/state.lds" /tmp/rt9l-A.lds
genA=$(call '{"req":"get_status"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["state"]["generation"])')
call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"sb1"}}' >/dev/null
sudo -n cp "$ST/state.lds" /tmp/rt9l-B.lds
genB=$(call '{"req":"get_status"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["state"]["generation"])')
echo "EVID: capture A (list, no block) gen=$genA; capture B (block sb1) gen=$genB (B must be greater)"
stop_daemon
sudo -n sh -c "cp /tmp/rt9l-A.lds '$ST/state.lds'; cp /tmp/rt9l-A.lds '$ST/state.bak.lds'"
start_daemon_root
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: both copies rolled back to A: gen=%s locked=%s enforcing=%s (the block is GONE: only root can roll back)" % (d["state"]["generation"], d["locked"], d["enforcing_ids"]))'
stop_daemon
sudo -n sh -c "cp /tmp/rt9l-A.lds '$ST/state.lds'; cp /tmp/rt9l-B.lds '$ST/state.bak.lds'"
start_daemon_root
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: primary=A(older), backup=B(newer): gen=%s locked=%s enforcing=%s (the backup GENERATION wins: a single-copy rollback is defeated)" % (d["state"]["generation"], d["locked"], d["enforcing_ids"]))'
GPID=""; "$FX/strangerapp" 30 & GPID=$!
watch_pid "non-listed app under the generation-guarded recovery, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
stop_daemon

echo "---- (b) both copies corrupted, then time syncs, then the RT7L-03 cancel re-test"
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
wait_time_ok || { stop_daemon; exit 1; }
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
print("EVID: after corruption with time synced: tampered=%s locked=%s time_ok=%s" % (d["tampered"], d["locked"], d["time_ok"]))'
echo "EVID: create_list while tampered      -> $(call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[]}}}' | head -c 70)"
echo "EVID: start_test while tampered       -> $(call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"tt1"}}' | head -c 70)"
echo "EVID: cancel_test while tampered (RT7L-03) -> $(call '{"req":"change","change":{"op":"cancel_test","id":"tt1"}}' | head -c 90)"
echo "EVID: protection_off while tampered   -> $(call '{"req":"change","change":{"op":"update_settings","settings":{"use_24h":false,"block_task_manager":true,"block_settings":true,"action":"close","notify_block_start":true,"notify_break_start":true,"notify_break_end":true,"notify_block_end":true,"chrome_allowed":[],"protection_on":false}}}' | head -c 120)"
stop_daemon
clean_dirs
echo "== phase state2 done"
