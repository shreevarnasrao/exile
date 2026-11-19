#!/usr/bin/env bash
# RT4L probe round 5: Y1 fixed (sleep operand) and the symlinked-folder arg path.
set -u
FX=/var/lib/lockdown-test/fixtures/rt4l
ST=/var/lib/lockdown-test/rt4l-state6
RUN=/var/lib/lockdown-test/rt4l-run6

sudo install -d -o "$USER" /var/lib/lockdown-test 2>/dev/null || true
pkill -f 'lockdownd run' 2>/dev/null || true
sleep 0.5
rm -rf "$FX" "$ST" "$RUN"; mkdir -p "$FX"

DASH=$(readlink -f "$([ -x /usr/bin/dash ] && echo /usr/bin/dash || echo /bin/sh)")
BASHD=$(readlink -f /bin/bash)

cli() {
  python3 - "$1" "$2" <<'PY'
import json, socket, sys
run_dir = sys.argv[1]
req = json.loads(sys.argv[2])
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(15)
s.connect(run_dir + "/lockdown.sock")
tok = open(run_dir + "/token").read().strip()
s.sendall((json.dumps({"req": "hello", "protocol": 1, "token": tok}) + "\n").encode())
buf = b""
while not buf.endswith(b"\n"):
    buf += s.recv(65536)
s.sendall((json.dumps(req) + "\n").encode())
buf = b""
while not buf.endswith(b"\n"):
    buf += s.recv(65536)
s.close()
print(buf.decode().strip().splitlines()[-1] if buf else "no-reply")
PY
}

wait_time() {
  python3 - "$1" <<'PY'
import json, socket, sys, time
run = sys.argv[1]
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(15)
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
    s.close(); return buf.decode()
ok = False; deadline = time.time() + 150
while time.time() < deadline:
    if '"time_ok":true' in call({"req": "get_status"}).replace(" ", ""):
        print("EVID: trusted time synced"); ok = True; break
    time.sleep(1)
print("EVID: trusted time ok:", ok)
PY
}

chk() {
  local tag=$1 pid=$2 note=$3 i rc
  for i in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$pid" 2>/dev/null; then
    echo "EVID: $tag ALIVE exe=$(readlink "/proc/$pid/exe" 2>/dev/null || echo gone) cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-90) [$note]"
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  else
    wait "$pid" 2>/dev/null; rc=$?
    if [ "$rc" = "137" ] || [ "$rc" = "9" ]; then
      echo "EVID: $tag KILLED [$note]"
    else
      echo "EVID: $tag EXITED-OWN rc=$rc [$note]"
    fi
  fi
  [ -f "$FX/ran-marker" ] && echo "EVID: $tag ran-marker PRESENT (the blocked content executed)" || true
  rm -f "$FX/ran-marker"
}

DM=""
for c in target/debug/lockdownd /data/home/lockdown/rt4l-redteam/target/debug/lockdownd; do
  [ -x "$c" ] && { DM=$c; break; }
done
[ -n "$DM" ] || { cargo build -p lockdown-service --features dev-escape || exit 71; DM=target/debug/lockdownd; }
echo "EVID: daemon binary: $DM"

cp "$DASH" "$FX/host"; cp "$BASHD" "$FX/mybash"
cp /bin/sleep "$FX/game"
printf '#!%s\ntouch %s/ran-marker\nsleep 300\n' "$FX/host" "$FX" > "$FX/script.sh"
mkdir -p "$FX/realdir"
printf '#!%s\ntouch %s/ran-marker\nsleep 300\n' "$FX/host" "$FX" > "$FX/realdir/through.sh"
ln -s "$FX/realdir" "$FX/linkdir"
chmod 755 "$FX"/host "$FX"/mybash "$FX"/game "$FX"/script.sh "$FX"/realdir/through.sh 2>/dev/null || true
sleep 0.05

LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/daemon.log" 2>&1 &
DPID=$!
for i in $(seq 1 150); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.2; done
echo "EVID: daemon up (pid $DPID)"
wait_time "$RUN"

sha() { sha256sum "$1" | cut -d' ' -f1; }
L1=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"block","apps":[{"path":"%s","name":"game","sha256":"%s"}]}}}' "$FX/game" "$(sha "$FX/game")")
cli "$RUN" "$L1" | tail -1
L2=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l2","name":"L2","kind":"block","apps":[{"path":"%s","name":"script.sh","sha256":"%s"},{"path":"%s","name":"through.sh","sha256":"%s"}]}}}' "$FX/script.sh" "$(sha "$FX/script.sh")" "$FX/realdir/through.sh" "$(sha "$FX/realdir/through.sh")")
cli "$RUN" "$L2" | tail -1
for lst in l1 l2; do
  cli "$RUN" "{\"req\":\"change\",\"change\":{\"op\":\"start_now\",\"list_id\":\"$lst\",\"minutes\":5,\"id\":\"rt4l5-$lst\"}}" | tail -1
done
sleep 0.6

echo "-- Z1: 16-arg bury with the sleep operand"
"$FX/mybash" -c 'exec "${16}" 60' skip01 skip02 skip03 skip04 skip05 skip06 skip07 skip08 skip09 skip10 skip11 skip12 skip13 skip14 skip15 skip16 "$FX/game" & chk Z1 $! "blocked game exec'd as 16th positional"

echo "-- Z2: blocked SCRIPT as the 16th positional (shebang re-exec control)"
rm -f "$FX/ran-marker"
"$FX/mybash" -c 'exec "${16}" 60' skip01 skip02 skip03 skip04 skip05 skip06 skip07 skip08 skip09 skip10 skip11 skip12 skip13 skip14 skip15 skip16 "$FX/script.sh" & chk Z2 $! "blocked script as 16th positional"

echo "-- Z3: path through a symlinked folder"
rm -f "$FX/ran-marker"
"$FX/host" "$FX/linkdir/through.sh" & chk Z3 $! "arg path = symlinked folder into the blocked file"

kill "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null
pkill -f 'lockdownd run' 2>/dev/null || true
echo "== round 5 done"
