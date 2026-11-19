#!/usr/bin/env bash
# RT4L probe round 2: the cases round 1 left open (awk, BASH_ENV forms, quoted path,
# symlinked arg path, >16-arg bury) and the allow-side RT1-11 fail-closed check.
# Phase 1 runs under the block lists; phase 2 restarts the daemon on fresh dirs with
# an allow list only, because an enforcing allowlist blocks everything else in scope.
set -u
FX=/var/lib/lockdown-test/fixtures/rt4l
ST=/var/lib/lockdown-test/rt4l-state
RUN=/var/lib/lockdown-test/rt4l-run
ST2=/var/lib/lockdown-test/rt4l-state2
RUN2=/var/lib/lockdown-test/rt4l-run2

sudo install -d -o "$USER" /var/lib/lockdown-test 2>/dev/null || true
pkill -f 'lockdownd run' 2>/dev/null || true
sleep 0.5

LD=$(readlink -f /lib64/ld-linux-x86-64.so.2)
DASH=$(readlink -f "$([ -x /usr/bin/dash ] && echo /usr/bin/dash || echo /bin/sh)")
BASHD=$(readlink -f /bin/bash)
AWK=$(readlink -f "$(command -v awk)")
PY=$(readlink -f /usr/bin/python3)
TAIL=$(readlink -f "$(command -v tail)")

cli() { # cli <rundir> <request-json>
  python3 - "$RUN" "$1" <<'PY'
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

wait_time() { # wait_time <rundir>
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

chk() { # chk <tag> <pid> <note>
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

# ---------- daemon with the block lists (phase 1) ----------
start_daemon() { # start_daemon <state> <run>
  LOCKDOWN_STATE_DIR="$1" LOCKDOWN_RUN_DIR="$2" "$DM" run >>"$FX/daemon.log" 2>&1 &
  DPID=$!
  for i in $(seq 1 150); do [ -S "$2/lockdown.sock" ] && return 0; sleep 0.2; done
  echo "EVID: FAIL: no socket"; exit 71
}

DMDIR=
DM=""
find_dm() {
  for c in target/debug/lockdownd "${CARGO_TARGET_DIR:-}/debug/lockdownd" /data/home/lockdown/rt4l-redteam/target/debug/lockdownd; do
    [ -x "$c" ] && { DM=$c; return 0; }
  done
  cargo build -p lockdown-service --features dev-escape || exit 71
  DM=target/debug/lockdownd
}
find_dm
echo "EVID: daemon binary: $DM"

rm -rf "$FX" "$ST" "$RUN"; mkdir -p "$FX"
mkfix() {
  cp "$DASH" "$FX/host"
  cp "$BASHD" "$FX/mybash"
  cp "$PY" "$FX/mypython"
  cp "$LD" "$FX/myld"
  cp "$AWK" "$FX/myawk"
  cp /bin/sleep "$FX/game"
  printf '#!%s\ntouch %s/ran-marker\nsleep 300\n' "$FX/host" "$FX" > "$FX/script.sh"
  printf 'import os, time\nos.system("touch %s/ran-marker")\ntime.sleep(300)\n' "$FX" > "$FX/script.py"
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
  cp "$FX/script.sh" "$FX/link-src.sh"
  ln -sf "$FX/script.sh" "$FX/link.sh" 2>/dev/null || cp "$FX/script.sh" "$FX/link.sh"
  printf '#!%s\ntouch %s/ran-marker\nsleep 300\n' "$FX/host" "$FX" > "$FX/renamed.sh"
  printf '#!%s\ntouch %s/ran-marker\nsleep 300\n' "$FX/host" "$FX" > "$FX/sneak.sh"
  printf '#!/bin/sh\nsleep 300\n' > "$FX/harmless.sh"
  cp "$DASH" "$FX/pysh"; printf 'x' >> "$FX/pysh"
  printf 'BEGIN { system("touch %s/ran-marker"); system("sleep 60") }\n' "$FX" > "$FX/script.awk"
  chmod 755 "$FX"/host "$FX"/mybash "$FX"/mypython "$FX"/myld "$FX"/myawk "$FX"/pysh \
            "$FX"/game "$FX"/script.sh "$FX"/script.py "$FX"/script.awk "$FX"/renamed.sh \
            "$FX"/sneak.sh "$FX"/harmless.sh "$FX"/stolen.py 2>/dev/null || true
  sleep 0.05
}
# NOTE: stolen.py stays the >32 MiB rename of big.py in phase 1; harmless.sh is never blocked.
sha() { sha256sum "$1" | cut -d' ' -f1; }

start_daemon "$ST" "$RUN"
echo "EVID: daemon up (pid $DPID)"
wait_time "$RUN"
mkfix
L1=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"block","apps":[{"path":"%s","name":"game","sha256":"%s"},{"path":"%s","name":"big.py","sha256":"%s"}]}}}' "$FX/game" "$(sha "$FX/game")" "$FX/big.py" "$(sha "$FX/big.py")")
cli "$RUN" "$L1" >/dev/null
L2=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l2","name":"L2","kind":"block","apps":[{"path":"%s","name":"script.sh","sha256":"%s"},{"path":"%s","name":"script.py","sha256":"%s"},{"path":"%s","name":"script.awk","sha256":"%s"}]}}}' "$FX/script.sh" "$(sha "$FX/script.sh")" "$FX/script.py" "$(sha "$FX/script.py")" "$FX/script.awk" "$(sha "$FX/script.awk")")
cli "$RUN" "$L2" >/dev/null
for lst in l1 l2; do
  cli "$RUN" "{\"req\":\"change\",\"change\":{\"op\":\"start_now\",\"list_id\":\"$lst\",\"minutes\":5,\"id\":\"rt4l-$lst\"}}" | tail -1
done
sleep 0.6

echo "-- X1: BASH_ENV with -c (bash behaviour control)"
mkfix; rm -f "$FX/ran-marker"
env "BASH_ENV=$FX/sneak.sh" "$FX/mybash" -c 'exit 0' & chk X1 $! "BASH_ENV + -c exit 0: src or not"

echo "-- X2: BASH_ENV with a script argument (the smuggle form)"
mkfix; rm -f "$FX/ran-marker"
env "BASH_ENV=$FX/sneak.sh" "$FX/mybash" "$FX/harmless.sh" & chk X2 $! "BASH_ENV carries the blocked path, script arg harmless"

echo "-- X3: RT3-04 retest, unlisted interpreter (awk copy)"
mkfix; rm -f "$FX/ran-marker"
"$FX/myawk" -f "$FX/script.awk" & chk X3 $! "awk copy runs blocked awk script"

echo "-- X4: quoted path form"
mkfix; rm -f "$FX/ran-marker"
"$FX/host" "'$FX/script.sh'" & chk X4 $! "single-quoted blocked path on the command line"

echo "-- X5: symlinked name"
mkfix; rm -f "$FX/ran-marker"
"$FX/host" "$FX/link.sh" & chk X5 $! "symlink named instead of the blocked script"

echo "-- X6: >16-arg bury with the blocked binary last"
mkfix; rm -f "$FX/ran-marker"
"$FX/mybash" -c 'exec "${17}"' skip01 skip02 skip03 skip04 skip05 skip06 skip07 skip08 skip09 skip10 skip11 skip12 skip13 skip14 skip15 skip16 "$FX/game" & chk X6 $! "blocked game as the 17th+ positional"

echo "-- X7: >32 MiB renamed copy (round-1 N2 confirm)"
mkfix; rm -f "$FX/ran-marker"
"$FX/mypython" "$FX/stolen.py" & chk X7 $! "byte-identical >32 MiB renamed blocked script via python copy"

kill "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null
pkill -f 'lockdownd run' 2>/dev/null || true
sleep 0.5

# ---------- daemon with the allow list only (phase 2): RT1-11 / ancestor rules ----------
rm -rf "$ST2" "$RUN2"; mkdir -p "$FX"
echo "-- E: allow-side writable rule (RT1-11 fail closed)"
start_daemon "$ST2" "$RUN2"
echo "EVID: daemon2 up (pid $DPID)"
wait_time "$RUN2"
mkfix
cp "$TAIL" "$FX/main"     # the allowlisted app fixture
chmod 755 "$FX/main"
LA=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l3","name":"L3","kind":"allow","apps":[{"path":"%s","name":"main","sha256":"%s"}]}}}' "$FX/main" "$(sha "$FX/main")")
cli "$RUN2" "$LA" >/dev/null
cli "$RUN2" '{"req":"change","change":{"op":"start_now","list_id":"l3","minutes":5,"id":"rt4l-l3"}}' | tail -1
sleep 0.6
"$FX/main" -n 5 < /dev/zero > /dev/null & chk E1 $! "allowlisted app itself: must be spared"
# In-place byte append: the size changes, the sha stops matching (RT1-11 fail closed).
printf 'Z' >> "$FX/main"
"$FX/main" -n 5 < /dev/zero > /dev/null & chk E2 $! "in-place modified allowlisted file: must die (fail closed)"

kill "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null
pkill -f 'lockdownd run' 2>/dev/null || true
echo "== round 2 done"
