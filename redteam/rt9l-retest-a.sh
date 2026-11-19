#!/usr/bin/env bash
# RT9L retest-a: the RT7L-01 poison battery and a hostile-field sweep (no crash, the
# daemon keeps enforcing); the RT6W-02 Linux twin (filler args/files past the scan
# bounds must flag arg_overflow and block); RT6W-03 (hash-less entries get backfilled);
# RT6W-04 (block-side helpers).
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null

fresh_dirs
mkgame "$FX/game" game
mkgame "$FX/app/game" g2
mkgame "$FX/app/shipping" shipping
cp /bin/bash "$FX/mybash" 2>/dev/null || cp /usr/bin/bash "$FX/mybash"
chmod 0777 "$FX/mybash"
printf '#!/bin/sh\ntouch %s/ran-marker\nsleep 30\n' "$FX" > "$FX/sc.sh"
chmod 0777 "$FX/sc.sh"
start_daemon
wait_time_ok || { kill -9 "$DPID"; exit 1; }

python3 - "$RUN" <<'PY'
import json, subprocess, sys
run = sys.argv[1]
MIN, IMAX, IMIN = 60000, 9223372036854775807, -9223372036854775808
def call(line):
    return subprocess.run(["python3","/tmp/rt9lcli.py",run,"--line",line],
                          capture_output=True,text=True).stdout.strip()
def say(label, reply): print("EVID: %s -> %s" % (label, reply[:120]))
say("create empty allow list l1",
    call(json.dumps({"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[]}}})))
now = json.loads(call('{"req":"get_status"}'))["status"]["trusted_now"]
def breaks(w, b): return {"work_min": w, "break_min": b}
def sched(i, start, end, list_id="l1", brk=None, rep=None, test=False):
    s = {"id": i, "list_id": list_id, "start": start, "end": {"type": "at", "end": end}}
    if brk: s["breaks"] = brk
    if rep: s["repeat"] = rep
    if test: s["test_mode"] = True
    return json.dumps({"req":"change","change":{"op":"add_schedule","schedule":s}})
battery = [
    ("RT7L-01 poison work1+CMAX", sched("p1", now+5000, now+120000, brk=breaks(1, 4294967295))),
    ("breaks 0+1",  sched("p2", now+5000, now+120000, brk=breaks(0, 1))),
    ("breaks 1+0",  sched("p3", now+5000, now+120000, brk=breaks(1, 0))),
    ("breaks 1441+1", sched("p4", now+5000, now+120000, brk=breaks(1441, 1))),
    ("breaks 1+1441", sched("p5", now+5000, now+120000, brk=breaks(1, 1441))),
    ("breaks CMAX+CMAX", sched("p6", now+5000, now+120000, brk=breaks(4294967295, 4294967295))),
    ("start i64::MIN", sched("p7", IMIN, IMIN+60000)),
    ("start i64::MAX end same", sched("p8", IMAX, IMAX)),
    ("end before start", sched("p9", now+100000, now+50)),
    ("daily repeat until i64::MAX, len 60 s",
     sched("p10", now, now+60000, rep={"type":"daily","until":IMAX})),
    ("repeat 25 h occurrence", sched("p11", now, now+90000000, rep={"type":"daily","until":now+90000000})),
    ("repeat weekday value 7", sched("p12", now, now+60000, rep={"type":"weekdays","days":[7],"until":now+600000})),
    ("repeat until before start", sched("p13", now, now+60000, rep={"type":"daily","until":now-60000})),
    ("test_mode via add_schedule", sched("p14", now, now+600000, test=True)),
    ("unknown list id", sched("p15", now, now+60000, list_id="nope")),
    ("empty weekday list", sched("p16", now, now+60000, rep={"type":"weekdays","days":[],"until":now+600000})),
]
for label, line in battery:
    say(label, call(line))
for line, label in [
    ('{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":0,"id":"nn0"}}', "start_now 0"),
    ('{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":6,"id":"nn6"}}', "start_now 6 (dev cap)"),
    ('{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":525601,"id":"nn1"}}', "start_now 525601"),
    ('{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":4294967295,"id":"nn2"}}', "start_now CMAX"),
    ('{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":3,"id":"tt3"}}', "start_test 3"),
    ('{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":11,"id":"tt11"}}', "start_test 11"),
    ('{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":6,"id":"tt6"}}', "start_test 6 (dev cap)"),
    ('{"req":"change","change":{"op":"update_list","list":{"id":"nosuch","name":"x","kind":"block","apps":[]}}}', "update_list unknown"),
]:
    say(label, call(line))
say("broken json line", call('{"req":"change",'))
say("deeply nested json", call('{"skip":' + '['*200 + ']'*200 + ',"req":"get_status"}'))
PY
echo "EVID: daemon after the hostile battery: $(alive)"
st=$(call '{"req":"get_status"}')
echo "EVID: schedules the battery stored: $(echo "$st" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["status"]["state"]["schedules"]))')"

# RT6W-03: a block list entry with NO sha; the service backfills identity from the file
echo "EVID: hash-less block entry -> $(call '{"req":"change","change":{"op":"create_list","list":{"id":"lb","name":"LB","kind":"block","apps":[{"path":"'$FX'/game","name":"game"}]}}}' | head -c 60)"
call '{"req":"change","change":{"op":"start_now","list_id":"lb","minutes":5,"id":"b1"}}' >/dev/null
call '{"req":"get_status"}' | python3 -c '
import json,sys
d = json.load(sys.stdin)["status"]
e = [a for l in d["state"]["lists"] if l["id"] == "lb" for a in l["apps"]]
print("EVID: stored lb entry: sha256=%s size=%s" % (bool(e[0].get("sha256")), e[0].get("size")))'
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "the blocked app itself (expect KILLED)" 12
kill -9 "$GPID" 2>/dev/null
mkgame "$FX/stolen" game
GPID=""; "$FX/stolen" 30 & GPID=$!
watch_pid "renamed byte-identical copy of a hash-less entry (expect KILLED by the backfilled sha)" 12
kill -9 "$GPID" 2>/dev/null
GPID=""; "$FX/app/shipping" 30 & GPID=$!
watch_pid "helper in the blocked app's folder (block-side helper, expect KILLED)" 12
kill -9 "$GPID" 2>/dev/null

# RT6W-02 twin: the arg-file scan bounds with an in-scope interpreter copy
call '{"req":"change","change":{"op":"create_list","list":{"id":"lb2","name":"LB2","kind":"block","apps":[{"path":"'$FX'/sc.sh","name":"sc.sh"}]}}}' >/dev/null
call '{"req":"change","change":{"op":"start_now","list_id":"lb2","minutes":5,"id":"b2"}}' >/dev/null
printf '#!/bin/sh\nsleep 30\n' > "$FX/holder.sh"
chmod 0777 "$FX/holder.sh"
FX="$FX" python3 - <<'PY'
import os, subprocess, time
FX = os.environ["FX"]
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
watch("RT6W-02 baseline: host runs the blocked script (expect KILLED, arg-file rule)",
      [FX + "/mybash", FX + "/sc.sh"])
watch("RT6W-02 control: holder alone, nothing blocked (expect ALIVE)",
      [FX + "/mybash", FX + "/holder.sh"], 8)
filler = ["f%05d" % i for i in range(16400)]
watch("RT6W-02 16400 filler args push the script past MAX_ARG_ARGS (expect KILLED via arg_overflow)",
      [FX + "/mybash", FX + "/holder.sh"] + filler + [FX + "/sc.sh"], 15)
os.makedirs(FX + "/files", exist_ok=True)
names = []
for i in range(4097):
    fn = "%s/files/f%05d" % (FX, i)
    with open(fn, "w") as f: f.write("x")
    names.append(fn)
watch("RT6W-02 4097 filler REAL FILES push the script past MAX_ARG_FILES (expect KILLED via arg_overflow)",
      [FX + "/mybash", FX + "/holder.sh"] + names + [FX + "/sc.sh"], 15)
PY
echo "EVID: daemon after the filler runs: $(alive)"
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
stop_daemon
clean_dirs
echo "== phase retest-a done"
