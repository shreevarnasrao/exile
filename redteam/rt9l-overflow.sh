#!/usr/bin/env bash
# RT9L overflow: attribution-clean re-test of RT6W-03 (hash-less entries get backfilled)
# and the RT6W-02 Linux twin (scan bounds -> arg_overflow). The entry folders and the
# process folders are SEPARATE, so the R30 block-side helper rule cannot explain a kill:
# the only lanes that can fire are sha (backfilled) and the arg-file/overflow rules.
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null
PHASE=overflow
FX=$ROOT_FIX/$PHASE
ST=/var/lib/lockdown-test/rt9l-$PHASE-state
RUN=/var/lib/lockdown-test/rt9l-$PHASE-run

rm -rf "$FX" "$ST" "$RUN"
install -d "$ST" "$RUN"
install -d "$FX/e1" "$FX/e2" "$FX/e3" "$FX/e2/sub2"
cp "$SLEEPBIN" "$FX/e1/game"; printf 'game' >> "$FX/e1/game"; chmod 0777 "$FX/e1/game"
cp "$SLEEPBIN" "$FX/e2/stolen"; printf 'game' >> "$FX/e2/stolen"; chmod 0777 "$FX/e2/stolen"
printf '#!/bin/sh\ntouch %s/ran-marker\nsleep 30\n' "$FX/e2" > "$FX/e2/sub2/sc.sh"
chmod 0777 "$FX/e2/sub2/sc.sh"
cp /bin/bash "$FX/e3/mybash" 2>/dev/null || cp /usr/bin/bash "$FX/e3/mybash"
chmod 0777 "$FX/e3/mybash"
printf '#!/bin/sh\nsleep 30\n' > "$FX/e3/holder.sh"; chmod 0777 "$FX/e3/holder.sh"

start_daemon
wait_time_ok || { kill -9 "$DPID"; exit 1; }

echo "EVID: hash-less block entry e1/game -> $(call '{"req":"change","change":{"op":"create_list","list":{"id":"lb","name":"LB","kind":"block","apps":[{"path":"'$FX'/e1/game","name":"game"}]}}}' | head -c 60)"
call '{"req":"change","change":{"op":"start_now","list_id":"lb","minutes":5,"id":"b1"}}' >/dev/null
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
e = [a for l in d["state"]["lists"] if l["id"] == "lb" for a in l["apps"]]
print("EVID: stored lb entry: sha256=%s size=%s (backfilled from the file)" % (bool(e[0].get("sha256")), e[0].get("size")))'
GPID=""; "$FX/e1/game" 30 & GPID=$!
watch_pid "the blocked app itself at its path, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
GPID=""; "$FX/e2/stolen" 30 & GPID=$!
watch_pid "byte-identical renamed copy in ANOTHER folder (no helper lane possible): expect KILLED by the backfilled sha alone" 12
kill -9 "$GPID" 2>/dev/null

echo "EVID: hash-less block entry sub2/sc.sh -> $(call '{"req":"change","change":{"op":"create_list","list":{"id":"lb2","name":"LB2","kind":"block","apps":[{"path":"'$FX'/e2/sub2/sc.sh","name":"sc.sh"}]}}}' | head -c 60)"
call '{"req":"change","change":{"op":"start_now","list_id":"lb2","minutes":5,"id":"b2"}}' >/dev/null
call '{"req":"change","change":{"op":"get_status"}}' >/dev/null

FX="$FX" python3 - <<'PY'
import os, subprocess, time
FX = os.environ["FX"]
mybash = FX + "/e3/mybash"
holder = FX + "/e3/holder.sh"
scsh = FX + "/e2/sub2/sc.sh"
def watch(label, argv, seconds=15):
    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time()
    while time.time() - t0 < seconds:
        if p.poll() is not None: break
        time.sleep(0.1)
    if p.poll() is None:
        print("EVID: %s -> ALIVE after %.1f s" % (label, time.time() - t0)); p.kill()
    else:
        print("EVID: %s -> KILLED (rc %s) after %.1f s" % (label, p.poll(), time.time() - t0))
watch("control: holder alone in e3 (entry lives in e2; no lane can fire) expect ALIVE",
      [mybash, holder], 10)
watch("RTF5/RTF8 sanity: the script named inside the bounds -> KILLED by the arg-file rule",
      [mybash, scsh, holder], 10)
filler = ["f%05d" % i for i in range(16400)]
watch("RT6W-02 16 400 filler args push the script past MAX_ARG_ARGS -> KILLED via arg_overflow",
      [mybash, holder] + filler + [scsh], 15)
os.makedirs(FX + "/e3/files", exist_ok=True)
names = []
for i in range(4097):
    fn = "%s/e3/files/f%05d" % (FX, i)
    with open(fn, "w") as f: f.write("x")
    names.append(fn)
watch("RT6W-02 4097 filler REAL FILES push the script past MAX_ARG_FILES -> KILLED via arg_overflow",
      [mybash, holder] + names + [scsh], 15)
PY
echo "EVID: daemon after the overflow runs: $(alive)"
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
stop_daemon
clean_dirs
echo "== phase overflow done"
