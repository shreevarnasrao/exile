#!/usr/bin/env bash
# RT9L ipc2: the parts of the ipc phase whose first run mis-read the evidence:
# (a) oversized lines with ALL replies read until close; (b) the wedge and drip storms
# with verdicts taken from the REPLY TEXT (a refused client never prints a status line).
set -u
case "${1:?lockdownd binary}" in /*) ;; *) set -- "$PWD/$1" ;; esac
cd "$(dirname "$0")" || exit 2
source ./rt9l-common.sh "$1"
cd - >/dev/null
PHASE=ipc2
FX=$ROOT_FIX/$PHASE
ST=/var/lib/lockdown-test/rt9l-$PHASE-state
RUN=/var/lib/lockdown-test/rt9l-$PHASE-run

rm -rf "$FX" "$ST" "$RUN"; install -d "$ST" "$RUN"; install -d "$FX"
mkgame "$FX/game" game
start_daemon
wait_time_ok || { kill -9 "$DPID"; exit 1; }
call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[]}}}' >/dev/null
call '{"req":"change","change":{"op":"create_list","list":{"id":"lb","name":"LB","kind":"block","apps":[{"path":"'$FX'/game","name":"game"}]}}}' >/dev/null
echo "EVID: StartNow lb -> $(call '{"req":"change","change":{"op":"start_now","list_id":"lb","minutes":5,"id":"bw1"}}' | head -c 60)"

RUN="$RUN" python3 - <<'PY'
import json, os, socket
run = os.environ["RUN"]
sock = run + "/lockdown.sock"
tok = open(run + "/token").read().strip()
def full(payload, read_for=8):
    """Hello, then payload; read EVERYTHING until EOF or timeout; report the last reply."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(read_for)
    try:
        s.connect(sock)
        s.sendall((json.dumps({"req":"hello","protocol":1,"token":tok}) + "\n").encode())
        try:
            r = s.recv(4096)
            hello_reply = r[:40].decode(errors="replace").strip()
        except OSError as e:
            return "hello-read failed %s" % e
        try:
            s.sendall(payload)
            send_note = "sent %d bytes" % len(payload)
        except OSError as e:
            return "hello ok (%s); SEND FAILED mid-write: %s" % (hello_reply, e)
        buf = b""
        try:
            while True:
                d = s.recv(65536)
                if not d:
                    return "hello ok (%s); %s; then EOF: last reply: %s" % (
                        hello_reply, send_note, buf.decode(errors="replace").strip()[:70] or "(none)")
                buf += d
        except socket.timeout:
            return "hello ok (%s); %s; NO CLOSE within %s s, pending %d bytes" % (
                hello_reply, send_note, read_for, len(buf))
    except OSError as e:
        return "REFUSED %s" % e
    finally:
        s.close()
print("EVID: invalid utf-8 line ->", full(b"\xff\xfe\xfd\n"))
print("EVID: two JSON docs on one line ->", full(b'{"req":"get_status"} {"req":"recent"}\n'))
for label, n in [("1 MiB exactly", 1024*1024), ("1 MiB and 1", 1024*1024 + 1), ("2 MiB", 2*1024*1024)]:
    print("EVID: %s line -> %s" % (label, full(b"x" * n + b"\n")[:110]))
PY

fresh_answered() { case "$1" in *'"res":"status"'*) return 0;; *) return 1;; esac; }

rm -f /tmp/rt9l-stop
echo "EVID: opening 16 never-read wedges"
i=1
while [ $i -le 16 ]; do
  python3 "$PA" "$RUN" --wedge 1 /tmp/rt9l-stop >/tmp/w$i.log 2>&1 &
  i=$((i+1))
done
sleep 3
grep -h -m1 "HELD\|FAILED" /tmp/w*.log | sort | uniq -c | sed 's/^/EVID:   /'
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game during the 16-wedge storm (block on), expect KILLED (R37)" 12
kill -9 "$GPID" 2>/dev/null
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 400)
if fresh_answered "$r"; then
  echo "EVID: fresh client DURING 16 wedges: ANSWERED - the wedges did not wedged the slots"
else
  echo "EVID: fresh client DURING 16 wedges: REFUSED: $(echo "$r" | head -c 120)"
fi
pkill -f -- "--wedge 1 /tmp/rt9l-stop"; sleep 2
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 100)
if fresh_answered "$r"; then
  echo "EVID: fresh client after the wedges are killed: ANSWERED (the slots returned)"
else
  echo "EVID: fresh client after the wedges are killed: still refused: $r"
fi

rm -f /tmp/rt9l-stop
echo "EVID: opening 16 one-byte-per-20s drips (RT7L-02)"
i=1
while [ $i -le 16 ]; do
  python3 "$PA" "$RUN" --drip 1 /tmp/rt9l-stop >/tmp/dr$i.log 2>&1 &
  i=$((i+1))
done
sleep 45
grep -h -m1 "HELD\|FAILED" /tmp/dr*.log | sort | uniq -c | sed 's/^/EVID:   /'
GPID=""; "$FX/game" 30 & GPID=$!
watch_pid "game during the drip storm (block on), expect KILLED (R37)" 12
kill -9 "$GPID" 2>/dev/null
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 400)
if fresh_answered "$r"; then
  echo "EVID: fresh client at 45 s of the drip storm: ANSWERED - the drips failed to hold"
else
  echo "EVID: fresh client at 45 s of the drip storm: REFUSED: $(echo "$r" | head -c 120) - RT7L-02 still holds"
fi
touch /tmp/rt9l-stop; sleep 2
pkill -f -- "--drip 1 /tmp/rt9l-stop" 2>/dev/null; sleep 2
r=$(timeout 12 python3 "$PA" "$RUN" --status 2>&1 | head -c 100)
if fresh_answered "$r"; then
  echo "EVID: fresh client after the drips release: ANSWERED"
else
  echo "EVID: fresh client after the drips release: still refused: $r"
fi
call '{"req":"change","change":{"op":"dev_escape"}}' >/dev/null
stop_daemon
clean_dirs
echo "== phase ipc2 done"
