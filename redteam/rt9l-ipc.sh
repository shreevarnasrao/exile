#!/usr/bin/env bash
# RT9L ipc (run 2): hello gate, forgery, replay, oversized lines, slot starvation.
# The block goes on BEFORE the storms so R37 checks are valid; wedge logs are printed.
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
def direct(payload, hello_tok=None, read_for=6):
    """One connection: optional hello with hello_tok, then payload; print the first reply."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(read_for)
    try:
        s.connect(sock)
        if hello_tok is not None:
            s.sendall((json.dumps({"req":"hello","protocol":1,"token":hello_tok}) + "\n").encode())
        try:
            s.sendall(payload)
        except OSError as e:
            return "send-failed %s" % e
        buf = b""
        try:
            while not buf.endswith(b"\n"):
                d = s.recv(65536)
                if not d:
                    return "CLOSED-BY-SERVER (after %d bytes)" % len(buf)
                buf += d
        except socket.timeout:
            return "NO-REPLY-WITHIN-6s (buf %d)" % len(buf)
        return buf.decode(errors="replace").strip()[:90]
    except OSError as e:
        return "REFUSED %s" % e
    finally:
        s.close()
print("EVID: hello with a wrong token ->", direct(json.dumps({"req":"hello","protocol":1,"token":"a"*64}).encode() + b"\n"))
print("EVID: hello with protocol 2 ->", direct(json.dumps({"req":"hello","protocol":2,"token":tok}).encode() + b"\n"))
print("EVID: hello with an empty token ->", direct(json.dumps({"req":"hello","protocol":1,"token":""}).encode() + b"\n"))
print("EVID: GetStatus without a hello ->", direct(b'{"req":"get_status"}\n'))
print("EVID: garbage after a good hello ->", direct(b"not json at all\n", hello_tok=tok))
print("EVID: two JSON docs on one line ->", direct(b'{"req":"get_status"} {"req":"recent"}\n', hello_tok=tok))
print("EVID: invalid utf-8 line ->", direct(b"\xff\xfe\xfd\n", hello_tok=tok))
for label, n in [("1 MiB exactly (+newline)", 1024*1024), ("1 MiB and 1 (+newline)", 1024*1024 + 1), ("2 MiB (+newline)", 2*1024*1024)]:
    print("EVID: %s line -> %s" % (label, direct(b"x" * n + b"\n", hello_tok=tok)[:70]))
PY

echo "---- replay: the same captured StartTest line twice (CLI reads the hello reply first)"
echo "EVID: replay 1st -> $(call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"replay"}}' | head -c 80)"
echo "EVID: replay 2nd -> $(call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"replay"}}' | head -c 120)"
echo "EVID: cancel the replay test -> $(call '{"req":"change","change":{"op":"cancel_test","id":"replay"}}' | head -c 80)"
echo "EVID: cancel it AGAIN -> $(call '{"req":"change","change":{"op":"cancel_test","id":"replay"}}' | head -c 80)"

echo "---- the storm battery starts with an ACTIVE block (R37 under stress)"
call '{"req":"change","change":{"op":"create_list","list":{"id":"lb","name":"LB","kind":"block","apps":[{"path":"'$FX'/game","name":"game"}]}}}' >/dev/null
echo "EVID: StartNow lb -> $(call '{"req":"change","change":{"op":"start_now","list_id":"lb","minutes":5,"id":"bw1"}}' | head -c 60)"
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "sanity: game with the block on and no storm, expect KILLED" 12
kill -9 "$GPID" 2>/dev/null

rm -f /tmp/rt9l-stop
echo "EVID: opening 16 never-read wedges (hello ok, flood 400 get_status, read nothing, hold)"
i=1
while [ $i -le 16 ]; do
  python3 "$PA" "$RUN" --wedge 1 /tmp/rt9l-stop >/tmp/w$i.log 2>&1 &
  i=$((i+1))
done
sleep 3
echo "EVID: wedge state after 3 s (their own prints):"
grep -h -m1 "HELD\|FAILED" /tmp/w*.log | sort | uniq -c | sed 's/^/EVID:   /'
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game during the 16-wedge storm (block on), expect KILLED (R37)" 12
kill -9 "$GPID" 2>/dev/null
t0=$(date +%s%N)
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 50); rc=$?
t1=$(date +%s%N)
if [ $rc -eq 0 ]; then
  echo "EVID: fresh client DURING wedges: ANSWERED ($(( (t1-t0)/1000000 )) ms) - the wedges failed to hold the slots"
else
  echo "EVID: fresh client DURING 16 wedges: REFUSED (rc $rc after $(( (t1-t0)/1000000 )) ms) - all 16 slots wedged"
fi
pkill -f -- "--wedge 1 /tmp/rt9l-stop"
sleep 2
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 50)
echo "EVID: fresh client after the wedges are killed: ${r:-refused}"

rm -f /tmp/rt9l-stop
echo "EVID: opening 16 one-byte-per-20s drips (RT7L-02)"
i=1
while [ $i -le 16 ]; do
  python3 "$PA" "$RUN" --drip 1 /tmp/rt9l-stop >/tmp/dr$i.log 2>&1 &
  i=$((i+1))
done
sleep 45
echo "EVID: drip state after 45 s (a silent client would be shed at 30 s):"
grep -h -m1 "HELD\|FAILED" /tmp/dr*.log | sort | uniq -c | sed 's/^/EVID:   /'
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game during the drip storm (block on), expect KILLED (R37)" 12
kill -9 "$GPID" 2>/dev/null
t0=$(date +%s%N)
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 50); rc=$?
t1=$(date +%s%N)
if [ $rc -eq 0 ]; then
  echo "EVID: fresh client at 45 s of the drip storm: ANSWERED - drips failed to hold slots"
else
  echo "EVID: fresh client at 45 s of the drip storm: REFUSED (rc $rc after $(( (t1-t0)/1000000 )) ms) - RT7L-02 still holds"
fi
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
