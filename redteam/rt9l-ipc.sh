#!/usr/bin/env bash
# RT9L ipc: hello gate, forged and replayed requests, oversized lines, and the
# socket-slot starvation: the RT7L-02 drip re-test plus a stronger never-read wedge.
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

RUN="$RUN" python3 - <<'PY'
import json, os, socket
run = os.environ["RUN"]
sock = run + "/lockdown.sock"
tok = open(run + "/token").read().strip()
def one(line, hello=True):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(6)
    try:
        s.connect(sock)
        if hello:
            s.sendall((json.dumps({"req":"hello","protocol":1,"token":tok}) + "\n").encode())
        s.sendall(line.encode())
        buf = b""
        try:
            while not buf.endswith(b"\n"):
                d = s.recv(65536)
                if not d: break
                buf += d
        except socket.timeout:
            pass
        return buf.decode(errors="replace").strip() or "CLOSED-NO-REPLY"
    except OSError as e:
        return "OS-ERROR %s" % e
    finally:
        s.close()
def raw(payload, hello=True):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(6)
    try:
        s.connect(sock)
        if hello:
            s.sendall((json.dumps({"req":"hello","protocol":1,"token":tok}) + "\n").encode())
            s.recv(4096)
        try:
            s.sendall(payload)
            r = s.recv(100)
            return ("server-answered %s" % r[:60]) if r else "EOF (closed)"
        except OSError as e:
            return "send-failed %s" % e
    finally:
        s.close()
print("EVID: wrong token hello ->", one(json.dumps({"req":"hello","protocol":1,"token":"a"*64}) + "\n", hello=False)[:70])
print("EVID: empty token hello ->", one(json.dumps({"req":"hello","protocol":1,"token":""}) + "\n", hello=False)[:70])
print("EVID: hello with protocol 2 ->", one(json.dumps({"req":"hello","protocol":2,"token":tok}) + "\n", hello=False)[:70])
print("EVID: GetStatus without hello ->", one('{"req":"get_status"}\n', hello=False)[:70])
print("EVID: garbage after hello ->", one('not json at all\n')[:70])
print("EVID: two JSON docs on one line ->", one('{"req":"get_status"} {"req":"recent"}\n')[:70])
print("EVID: invalid utf-8 line ->", raw(b"\xff\xfe\xfd\n"))
for label, n in [("1 MiB exactly", 1024*1024), ("1 MiB + 1", 1024*1024 + 1), ("2 MiB", 2*1024*1024)]:
    try:
        print("EVID: %s line -> %s" % (label, raw(b"x" * n + b"\n")[:80]))
    except Exception as e:
        print("EVID: %s line -> client-side exception %s" % (label, e))
line = json.dumps({"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"replay"}})
print("EVID: replay start_test 1st ->", one(line)[:60])
print("EVID: replay start_test 2nd ->", one(line)[:100])
print("EVID: cancel the replay test ->", one(json.dumps({"req":"change","change":{"op":"cancel_test","id":"replay"}}))[:60])
print("EVID: cancel it AGAIN ->", one(json.dumps({"req":"change","change":{"op":"cancel_test","id":"replay"}}))[:60])
PY

# the never-read wedge: hello, flood GetStatus, never read the responses
rm -f /tmp/rt9l-stop
echo "EVID: opening 16 never-read wedges (flood get_status, read nothing)"
i=1
while [ $i -le 16 ]; do
  python3 "$PA" "$RUN" --wedge 1 /tmp/rt9l-stop >/tmp/w$i.log 2>&1 &
  i=$((i+1))
done
sleep 3
echo "EVID: StartNow during the wedge storm -> $(call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"bw1"}}' | head -c 60)"
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game during the 16-wedge storm, enforcement must continue, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
t0=$(date +%s%N)
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 50); rc=$?
t1=$(date +%s%N)
if [ $rc -eq 0 ]; then
  echo "EVID: fresh client DURING wedges: answered ($(( (t1-t0)/1000000 )) ms) - wedges failed to hold slots"
else
  echo "EVID: fresh client DURING 16 wedges: REFUSED (rc $rc, $(( (t1-t0)/1000000 )) ms): $r"
fi
pkill -f -- "--wedge 1 /tmp/rt9l-stop"; sleep 2
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 50)
echo "EVID: fresh client after the wedges are killed: ${r:-refused}"

# the drip (RT7L-02): one byte every 20 s defeats the 30 s idle shed
rm -f /tmp/rt9l-stop
echo "EVID: opening 16 one-byte-per-20s drips"
i=1
while [ $i -le 16 ]; do
  python3 "$PA" "$RUN" --drip 1 /tmp/rt9l-stop >/tmp/dr$i.log 2>&1 &
  i=$((i+1))
done
sleep 45
t0=$(date +%s%N)
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 50); rc=$?
t1=$(date +%s%N)
if [ $rc -eq 0 ]; then
  echo "EVID: fresh client at 45 s of the drip storm: answered (drips failed to hold slots)"
else
  echo "EVID: fresh client at 45 s of the drip storm: REFUSED (rc $rc, $(( (t1-t0)/1000000 )) ms) - RT7L-02 still holds"
fi
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game during the drip storm, enforcement must continue, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null
touch /tmp/rt9l-stop
sleep 2
pkill -f -- "--drip 1 /tmp/rt9l-stop" 2>/dev/null
sleep 2
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 50)
echo "EVID: fresh client after the drips release: ${r:-refused}"
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
stop_daemon
clean_dirs
echo "== phase ipc done"
