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
rm -rf "$FX" "$ST" "$RUN"; mkdir -p "$FX"
cp /bin/sleep "$FX/game"
printf '#!/bin/sh\ntouch %s/ran-by-script\n' "$FX" > "$FX/script.sh"
chmod 755 "$FX/game" "$FX/script.sh"

LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/daemon.log" 2>&1 &
DPID=$!
for i in $(seq 1 100); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.2; done
echo "EVID: daemon up (pid $DPID), sock=$RUN/lockdown.sock"

SHA=$(sha256sum "$FX/game" | cut -d' ' -f1)
LIST=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L","kind":"block","apps":[{"path":"%s","name":"game","sha256":"%s"}]}}}' "$FX/game" "$SHA")
python3 "$HERE/rt2cli.py" "$RUN" "$LIST"
python3 "$HERE/rt2cli.py" "$RUN" "$LIST"

# R26 fail-closed: no block can start before the daemon trusts its clock. Poll up to 60 s.
python3 - "$RUN" <<'PY'
import json, socket, sys, time

run = sys.argv[1]

def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(run + "/lockdown.sock")
    s.sendall((json.dumps({"req": "hello", "protocol": 1, "token": open(run + "/token").read().strip()}) + "\n").encode())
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
    if '"time_ok":true' in reply.replace(" ", ""):
        print("EVID: trusted time synced:", reply[:400])
        ok = True
        break
    time.sleep(1)
print("EVID: trusted time ok:", ok)
PY

python3 "$HERE/rt2cli.py" "$RUN" '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":5,"id":"rt2-probe"}}'

# Case A (control): the blocked copy runs direct; the daemon must kill it.
"$FX/game" 30 & GPID=$!
sleep 2
if kill -0 "$GPID" 2>/dev/null; then echo "EVID: A direct blocked copy: alive (NOT killed)"; else echo "EVID: A direct blocked copy: killed"; fi

# Case B: the same blocked copy, launched through the ELF loader; the image is ld.so.
rm -f "$FX/ran-by-script"
/lib64/ld-linux-x86-64.so.2 "$FX/game" 300 & LPID=$!
sleep 2
if kill -0 "$LPID" 2>/dev/null; then echo "EVID: B loader-run of blocked copy: alive after 2 s (bypass)"; else echo "EVID: B loader-run of blocked copy: killed"; fi
EXE=$(readlink "/proc/$LPID/exe" 2>/dev/null || echo gone)
echo "EVID: B loader process exe=$EXE"
kill -9 "$LPID" 2>/dev/null

# Case C: the blocked script, wrapped in bash -c with its content (no path anywhere).
rm -f "$FX/ran-by-script"
bash -c "$(cat "$FX/script.sh")"
[ -f "$FX/ran-by-script" ] && echo "EVID: C bash -c content-wrap: marker written (bypass)" || echo "EVID: C bash -c content-wrap: no marker (held)"

# Case D: the blocked script fed to bash on stdin.
rm -f "$FX/ran-by-script"
bash < "$FX/script.sh"
[ -f "$FX/ran-by-script" ] && echo "EVID: D stdin-run: marker written (bypass)" || echo "EVID: D stdin-run: no marker (held)"

# Case E: direct run of the blocked script; a script host must be killed (RT1-02 fix).
rm -f "$FX/ran-by-script"
"$FX/script.sh"
sleep 1
[ -f "$FX/ran-by-script" ] && echo "EVID: E direct script run: marker written (bypass)" || echo "EVID: E direct script run: killed (held)"

kill -9 "$GPID" 2>/dev/null
kill "$DPID" 2>/dev/null
rm -f "$FX/ran-by-script"
echo "== probe done"
