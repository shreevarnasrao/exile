#!/usr/bin/env bash
# RT4L probe round 4: the three loose ends - the 16-arg bury with the right positional,
# PYTHONSTARTUP (python's env-carried path), and the relative-arg + cwd control.
set -u
FX=/var/lib/lockdown-test/fixtures/rt4l
ST=/var/lib/lockdown-test/rt4l-state5
RUN=/var/lib/lockdown-test/rt4l-run5

sudo install -d -o "$USER" /var/lib/lockdown-test 2>/dev/null || true
pkill -f 'lockdownd run' 2>/dev/null || true
sleep 0.5
rm -rf "$FX" "$ST" "$RUN"; mkdir -p "$FX"

DASH=$(readlink -f "$([ -x /usr/bin/dash ] && echo /usr/bin/dash || echo /bin/sh)")
BASHD=$(readlink -f /bin/bash)
PY=$(readlink -f /usr/bin/python3)

cli() { # cli <rundir> <request-json>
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

cp "$DASH" "$FX/host"; cp "$BASHD" "$FX/mybash"; cp "$PY" "$FX/mypython"
cp /bin/sleep "$FX/game"
printf '#!%s\ntouch %s/ran-marker\nsleep 300\n' "$FX/host" "$FX" > "$FX/script.sh"
printf '#!%s\ntouch %s/ran-marker\nsleep 300\n' "$FX/host" "$FX" > "$FX/rel-blocked.sh"
printf '#!/bin/sh\nsleep 300\n' > "$FX/harmless.sh"
printf 'import os, time\nos.system("touch %s/ran-marker")\ntime.sleep(300)\n' "$FX" > "$FX/script.py"
# the byte-identical >32 MiB blocked script and its rename
python3 - "$FX/big.py" <<'PY'
import sys
target = sys.argv[1]
with open(target, "w") as f:
    f.write("import os, time\n")
    f.write('os.system("touch /var/lib/lockdown-test/fixtures/rt4l/ran-marker")\n')
    line = "# " + "x" * 78 + "\n"
    for i in range(450000):
        f.write(line)
    f.write("time.sleep(300)\n")
PY
cp "$FX/big.py" "$FX/stolen.py"
chmod 755 "$FX"/host "$FX"/mybash "$FX"/mypython "$FX"/game "$FX"/script.sh \
          "$FX"/rel-blocked.sh "$FX"/harmless.sh "$FX"/script.py "$FX"/stolen.py 2>/dev/null || true
sleep 0.05

# starts the daemon, creates both lists, starts the blocks
LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/daemon.log" 2>&1 &
DPID=$!
for i in $(seq 1 150); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.2; done
echo "EVID: daemon up (pid $DPID)"
wait_time "$RUN"

sha() { sha256sum "$1" | cut -d' ' -f1; }
L1=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"block","apps":[{"path":"%s","name":"game","sha256":"%s"},{"path":"%s","name":"big.py","sha256":"%s"}]}}}' "$FX/game" "$(sha "$FX/game")" "$FX/big.py" "$(sha "$FX/big.py")")
cli "$RUN" "$L1" | tail -1
L2=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l2","name":"L2","kind":"block","apps":[{"path":"%s","name":"script.sh","sha256":"%s"},{"path":"%s","name":"script.py","sha256":"%s"},{"path":"%s","name":"rel-blocked.sh","sha256":"%s"}]}}}' "$FX/script.sh" "$(sha "$FX/script.sh")" "$FX/script.py" "$(sha "$FX/script.py")" "$FX/rel-blocked.sh" "$(sha "$FX/rel-blocked.sh")")
cli "$RUN" "$L2" | tail -1
for lst in l1 l2; do
  cli "$RUN" "{\"req\":\"change\",\"change\":{\"op\":\"start_now\",\"list_id\":\"$lst\",\"minutes\":5,\"id\":\"rt4l4-$lst\"}}" | tail -1
done
sleep 0.6

echo "-- Y1: 16-arg bury, blocked binary as the 16th positional (exec runs it)"
"$FX/mybash" -c 'exec "${16}"' skip01 skip02 skip03 skip04 skip05 skip06 skip07 skip08 skip09 skip10 skip11 skip12 skip13 skip14 skip15 skip16 "$FX/game" & chk Y1 $! "blocked game as 16th positional"

echo "-- Y2: 16-arg bury, blocked SCRIPT as the 16th positional (kernel shebang re-exec)"
"$FX/mybash" -c 'exec "${16}"' skip01 skip02 skip03 skip04 skip05 skip06 skip07 skip08 skip09 skip10 skip11 skip12 skip13 skip14 skip15 skip16 "$FX/rel-blocked.sh" & chk Y2 $! "blocked script as 16th positional"

echo "-- Y3: PYTHONSTARTUP (env-carried path, python)"
rm -f "$FX/ran-marker"
env "PYTHONSTARTUP=$FX/script.py" "$FX/mypython" -i < /dev/null > /dev/null 2>&1 & chk Y3 $! "PYTHONSTARTUP carries the blocked python file"

echo "-- Y4: >32 MiB byte-identical renamed copy (final confirm)"
"$FX/mypython" "$FX/stolen.py" & chk Y4 $! "byte-identical >32 MiB renamed blocked script"

echo "-- Y5: relative arg, cwd inside the fixture, named file (positive control)"
rm -f "$FX/ran-marker"
( cd "$FX" && exec "$FX/mybash" rel-blocked.sh ) & chk Y5 $! "relative arg resolved via /proc cwd, then caught"

kill "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null
pkill -f 'lockdownd run' 2>/dev/null || true
echo "== round 4 done"
