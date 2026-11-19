#!/usr/bin/env bash
# RT2 live probe (pass 2): drive a dev-escape lockdownd child. Prints EVID lines.
# Usage: bash redteam/rt2probe.sh /path/to/lockdownd
set -u
DM=$1
FX=/var/lib/lockdown-test/fixtures/rt2p
ST=/var/lib/lockdown-test/rt2p-state
RUN=/var/lib/lockdown-test/rt2p-run
HERE=$(cd "$(dirname "$0")" && pwd)

sudo install -d -o "$USER" /var/lib/lockdown-test 2>/dev/null || true
pkill -f 'lockdownd run' 2>/dev/null || true
sleep 0.5
rm -rf "$FX" "$ST" "$RUN"; mkdir -p "$FX"
cp /bin/sleep "$FX/game"
cp /bin/dash "$FX/host" 2>/dev/null || cp /bin/sh "$FX/host"
printf '#!%s\ntouch %s/ran-by-script\nsleep 60\n' "$FX/host" "$FX" > "$FX/script.sh"
printf '#!/bin/sh\ntouch %s/ran-by-script2\nsleep 60\n' "$FX" > "$FX/script2.sh"
cp /bin/bash "$FX/mybash" 2>/dev/null || true
mkfix() {
  cp /bin/sleep "$FX/game"
  cp /bin/dash "$FX/host" 2>/dev/null || cp /bin/sh "$FX/host"
  printf '#!%s\ntouch %s/ran-by-script\nsleep 60\n' "$FX/host" "$FX" > "$FX/script.sh"
  printf '#!/bin/sh\ntouch %s/ran-by-script2\nsleep 60\n' "$FX" > "$FX/script2.sh"
  cp /bin/bash "$FX/mybash" 2>/dev/null || true
  chmod 755 "$FX/game" "$FX/script.sh" "$FX/script2.sh" "$FX/host" "$FX/mybash" 2>/dev/null || true
}
mkfix

LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/daemon.log" 2>&1 &
DPID=$!
for i in $(seq 1 100); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.2; done
echo "EVID: daemon up (pid $DPID), sock=$RUN/lockdown.sock"

SHA_GAME=$(sha256sum "$FX/game" | cut -d' ' -f1)
SHA_SCR=$(sha256sum "$FX/script.sh" | cut -d' ' -f1)
SHA_SCR2=$(sha256sum "$FX/script2.sh" | cut -d' ' -f1)
L1=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"block","apps":[{"path":"%s","name":"game","sha256":"%s"}]}}}' "$FX/game" "$SHA_GAME")
L2=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l2","name":"L2","kind":"block","apps":[{"path":"%s","name":"script.sh","sha256":"%s"},{"path":"%s","name":"script2.sh","sha256":"%s"}]}}}' "$FX/script.sh" "$SHA_SCR" "$FX/script2.sh" "$SHA_SCR2")
python3 "$HERE/rt2cli.py" "$RUN" "$L1" | tail -1
python3 "$HERE/rt2cli.py" "$RUN" "$L2" | tail -1

# R26 fail-closed: no block can start before the daemon trusts its clock. Poll up to 90 s.
python3 - "$RUN" <<'PY'
import json, socket, sys, time

run = sys.argv[1]

def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(run + "/lockdown.sock")
    tok = open(run + "/token").read().strip()
    s.sendall((json.dumps({"req": "hello", "protocol": 1, "token": tok}) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        buf += s.recv(65536)
    s.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        buf += s.recv(65536)
    s.close()
    return buf.decode().strip()

deadline = time.time() + 90
ok = False
while time.time() < deadline:
    reply = call({"req": "get_status"})
    if '"time_ok":true' in reply.replace(" ", "").replace('"time_ok": true', '"time_ok":true'):
        print("EVID: trusted time synced")
        ok = True
        break
    time.sleep(1)
print("EVID: trusted time ok:", ok)
PY

python3 "$HERE/rt2cli.py" "$RUN" '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"rt2-b1"}}' | tail -1
python3 "$HERE/rt2cli.py" "$RUN" '{"req":"change","change":{"op":"start_now","list_id":"l2","minutes":5,"id":"rt2-b2"}}' | tail -1

# Case A: the blocked game copy runs direct; the daemon must kill it.
mkfix
"$FX/game" 30 & GPID=$!
T0=$(date +%s%N)
for i in $(seq 1 60); do kill -0 "$GPID" 2>/dev/null || break; sleep 0.05; done
T1=$(date +%s%N)
if kill -0 "$GPID" 2>/dev/null; then
  echo "EVID: A direct blocked copy: alive (NOT killed)"
else
  echo "EVID: A direct blocked copy: killed in $(( (T1-T0)/1000000 )) ms"
fi

# Case B: the same blocked copy through the ELF loader; the image is ld.so.
mkfix
/lib64/ld-linux-x86-64.so.2 "$FX/game" 300 & LPID=$!
sleep 2
if kill -0 "$LPID" 2>/dev/null; then
  echo "EVID: B loader-run of blocked copy: alive after 2 s (BYPASS)"
  echo "EVID: B loader process exe=$(readlink /proc/$LPID/exe 2>/dev/null || echo gone)"
else
  echo "EVID: B loader-run of blocked copy: killed"
fi

# Case F0: the standard-shebang script (interpreter /bin/sh, a KNOWN host) runs direct.
mkfix
rm -f "$FX/ran-by-script2"
"$FX/script2.sh" & S2PID=$!
sleep 2
if kill -0 "$S2PID" 2>/dev/null; then
  echo "EVID: F0 /bin/sh-shebang script direct: alive after 2 s (RT1-02 fix FAILED live)"
  echo "EVID: F0 host exe=$(readlink /proc/$S2PID/exe 2>/dev/null || echo gone)"
  echo "EVID: F0 marker present: $([ -f "$FX/ran-by-script2" ] && echo yes || echo no)"
else
  echo "EVID: F0 /bin/sh-shebang script direct: host killed (RT1-02 fix holds live)"
fi

# Case F1: the blocked script (shebang points at the in-scope host copy) runs direct.
mkfix
rm -f "$FX/ran-by-script"
"$FX/script.sh" & SPID=$!
sleep 2
if kill -0 "$SPID" 2>/dev/null; then
  echo "EVID: F1 direct script run: alive after 2 s (host not killed)"
  echo "EVID: F1 host exe=$(readlink /proc/$SPID/exe 2>/dev/null || echo gone)"
  echo "EVID: F1 marker present: $([ -f "$FX/ran-by-script" ] && echo yes || echo no)"
else
  echo "EVID: F1 direct script run: host killed (RT1-02 fix holds live)"
fi

# Case F2: the same script, run by a RENAMED interpreter copy (name is not a known host).
mkfix
rm -f "$FX/ran-by-script"
"$FX/mybash" "$FX/script.sh" & RPID=$!
sleep 2
if kill -0 "$RPID" 2>/dev/null; then
  echo "EVID: F2 renamed host runs blocked script: alive (BYPASS)"
  echo "EVID: F2 exe=$(readlink /proc/$RPID/exe 2>/dev/null || echo gone)"
  echo "EVID: F2 marker present: $([ -f "$FX/ran-by-script" ] && echo yes || echo no)"
else
  echo "EVID: F2 renamed host runs blocked script: killed"
fi

# Case I: a short-lived blocked run (less than one 500 ms tick) does its work unpunished.
mkfix
KILLED=0; ESCAPED=0; N=5
for j in $(seq 1 $N); do
  KPID=""
  "$FX/game" 0.2 & KPID=$!
  wait "$KPID" 2>/dev/null; RC=$?
  if [ "$RC" = "137" ] || [ "$RC" = "9" ]; then KILLED=$((KILLED+1)); else ESCAPED=$((ESCAPED+1)); fi
  sleep 0.4
done
echo "EVID: I short-lived blocked runs (0.2 s): killed $KILLED of $N, escaped $ESCAPED"

# Case G: the blocked script through bash -c with its content (no path anywhere).
mkfix
rm -f "$FX/ran-by-script"
bash -c "$(cat "$FX/script.sh")" & WPID=$!
sleep 2
kill -9 "$WPID" 2>/dev/null
[ -f "$FX/ran-by-script" ] && echo "EVID: G bash -c content-wrap: marker written (BYPASS)" || echo "EVID: G bash -c content-wrap: no marker (held)"

# Case H: the blocked script on stdin.
mkfix
rm -f "$FX/ran-by-script"
bash < "$FX/script.sh" & XPID=$!
sleep 2
kill -9 "$XPID" 2>/dev/null
[ -f "$FX/ran-by-script" ] && echo "EVID: H stdin-run: marker written (BYPASS)" || echo "EVID: H stdin-run: no marker (held)"

kill -9 "$GPID" "$LPID" 2>/dev/null
kill "$DPID" 2>/dev/null
rm -f "$FX/ran-by-script"
echo "== probe done"
