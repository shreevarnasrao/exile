#!/usr/bin/env bash
# RT4L probe (pass 4 worker rt4l): re-test RT3-01..04 live, then attack the RTF5 arg-file rule.
set -u
DM=${1:-}
if [ -z "$DM" ]; then
  CTD=${CARGO_TARGET_DIR:-target}
  DM="$CTD/debug/lockdownd"
  if [ ! -x "$DM" ]; then
    echo "EVID: building lockdownd on the VM"
    cargo build -p lockdown-service --features dev-escape || exit 71
  fi
fi
FX=/var/lib/lockdown-test/fixtures/rt4l
ST=/var/lib/lockdown-test/rt4l-state
RUN=/var/lib/lockdown-test/rt4l-run
HERE=$(cd "$(dirname "$0")" && pwd)

sudo install -d -o "$USER" /var/lib/lockdown-test 2>/dev/null || true
pkill -f 'lockdownd run' 2>/dev/null || true
sleep 0.5
rm -rf "$FX" "$ST" "$RUN"; mkdir -p "$FX"

LD=$(readlink -f /lib64/ld-linux-x86-64.so.2)
DASH=$(readlink -f "$([ -x /usr/bin/dash ] && echo /usr/bin/dash || echo /bin/sh)")
BASHD=$(readlink -f /bin/bash)
AWK=$(readlink -f "$(command -v awk)")
PY=$(readlink -f /usr/bin/python3)

mkfix() {
  cp "$DASH" "$FX/host"
  cp "$BASHD" "$FX/mybash"
  cp "$PY" "$FX/mypython"
  cp "$LD" "$FX/myld"
  cp "$AWK" "$FX/myawk"
  cp /bin/sleep "$FX/game"
  printf '#!%s\ntouch %s/ran-marker\nsleep 300\n' "$FX/host" "$FX" > "$FX/script.sh"
  printf 'import os, time\nos.system("touch %s/ran-marker")\ntime.sleep(300)\n' "$FX" > "$FX/script.py"
  # A >32 MiB byte-identical python script: header + padding comment lines, single file.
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
with open(target) as f:
    size = len(f.read())
print("EVID: big.py size", size, "BR>32MiB" if size > 32 * 1024 * 1024 else "SMALL")
PY
  [ "$(stat -c%s "$FX/big.py" 2>/dev/null || echo 0)" -gt 33554432 ] || echo "EVID: WARN big.py under 32 MiB"; rm -f "$FX/ran-marker2"
  # The renamed byte-identical copies used in the attack phase.
  cp "$FX/big.py" "$FX/stolen.py" 2>/dev/null || true
  cp "$FX/script.sh" "$FX/sneak.sh"
  cp "$DASH" "$FX/pysh"
  printf 'x' >> "$FX/pysh"
  printf 'BEGIN { system("touch %s/ran-marker"); system("sleep 60") }\n' "$FX" > "$FX/script.awk"
  chmod 755 "$FX/host" "$FX/mybash" "$FX/mypython" "$FX/myld" "$FX/myawk" "$FX/pysh" \
            "$FX/game" "$FX/script.sh" "$FX/script.py" "$FX/stolen.py" "$FX/sneak.sh" "$FX/script.awk" 2>/dev/null || true
  sleep 0.05
}
mkfix

cli() {
  python3 - "$RUN" "$1" <<'PY'
import json, socket, sys
run, req = sys.argv[1], json.loads(sys.argv[2])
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
s.close()
print(buf.decode().strip().splitlines()[-1] if buf else "no-reply")
PY
}

# liveness: poll up to 4 s; report KILLED (SIGKILL), ALIVE, or EXITED-OWN (self exit).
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

# Daemon start.
LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/daemon.log" 2>&1 &
DPID=$!
for i in $(seq 1 150); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.2; done
echo "EVID: daemon up (pid $DPID) fx=$FX"

sha() { sha256sum "$1" | cut -d' ' -f1; }
L1=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"block","apps":[{"path":"%s","name":"game","sha256":"%s"},{"path":"%s","name":"big.py","sha256":"%s"}]}}}' "$FX/game" "$(sha "$FX/game")" "$FX/big.py" "$(sha "$FX/big.py")")
cli "$L1" >/dev/null
LSCR=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l2","name":"L2","kind":"block","apps":[{"path":"%s","name":"script.sh","sha256":"%s"},{"path":"%s","name":"script.py","sha256":"%s"}]}}}' "$FX/script.sh" "$(sha "$FX/script.sh")" "$FX/script.py" "$(sha "$FX/script.py")")
cli "$LSCR" >/dev/null

# Wait for trusted time (R26 refuses any block before it), then start 5 min blocks.
python3 - "$RUN" <<'PY'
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
for lst in l1 l2; do
  cli "{\"req\":\"change\",\"change\":{\"op\":\"start_now\",\"list_id\":\"$lst\",\"minutes\":5,\"id\":\"rt4l-$lst\"}}" | tail -1
done
sleep 0.6

##### CASE A: RT3-01 retest (copied loader with a value option) #####
echo "-- CASE A: RT3-01 retest"
mkfix
"$FX/game" 300 & chk A1 $! "control: direct run of blocked copy"
mkfix
"$FX/myld" --library-path "$FX" "$FX/game" 300 & chk A4 $! "RT3-01: copied loader with --library-path value opt"
mkfix
"$FX/myld" --argv0 somename "$FX/game" 300 & chk A5 $! "RT3-01: copied loader with --argv0 value opt"
mkfix
"$FX/myld" "--library-path=$FX" "$FX/game" 300 & chk A7 $! "RT3-01 control: copied loader, ATTACHED form"
mkfix
cp "$LD" "$FX/ld-linux-x86-64.so.2"
"$FX/ld-linux-x86-64.so.2" "$FX/game" 300 & chk A2b $! "RT2-01 retest: loader UNDER ITS OWN NAME, copied in scope"

##### CASE B: RT3-03 retest (value-option decoys on listed hosts) #####
echo "-- CASE B: RT3-03 retest"
mkfix; rm -f "$FX/ran-marker"
"$FX/mybash" -o vi "$FX/script.sh" & chk D1 $! "RT3-03: bash -o <value> hides the script (spaced form)"
mkfix; rm -f "$FX/ran-marker"
"$FX/mypython" -X importtime "$FX/script.py" & chk D2 $! "RT3-03: python -X <value> hides the script"
mkfix; rm -f "$FX/ran-marker"
cp "$FX/script.sh" "$FX/renamed.sh"
"$FX/host" "$FX/renamed.sh" & chk B3 $! "RT3-02: renamed byte-identical script, byte-identical host"
mkfix; rm -f "$FX/ran-marker"
ln -f "$FX/script.sh" "$FX/hard.lnk" 2>/dev/null || cp "$FX/script.sh" "$FX/hard.lnk"
"$FX/host" "$FX/hard.lnk" & chk B5 $! "RT3-02: HARD LINK of the blocked script (same inode+sha)"

##### CASE N: the arg-file rule attacks #####
echo "-- CASE N: arg-file attacks"
mkfix; rm -f "$FX/ran-marker"
# N2: a >32 MiB byte-identical renamed copy of a blocked script runs by python3.
"$FX/mypython" "$FX/stolen.py" & chk N2 $! "NEW: >32 MiB renamed copy, hash skipped above the cap"
mkfix; rm -f "$FX/ran-marker"
# N3: the path sits inside an env-var assignment (never resolves as a file).
env "BASH_ENV=$FX/sneak.sh" "$FX/mybash" -c 'exit 0' & chk N3 $! "NEW: BASH_ENV=<path> env var carries the path"
mkfix; rm -f "$FX/ran-marker"
# N4: the path read from a file descriptor.
"$FX/mybash" /dev/fd/3 3< "$FX/script.sh" & chk N4 $! "NEW: script read from /dev/fd/3"

##### CASE C: unlisted interpreter + patched host #####
echo "-- CASE C: unlisted interpreter"
mkfix; rm -f "$FX/ran-marker"
"$FX/myawk" -f "$FX/script.sh" & chk C1b $! "NEW: unlisted interpreter (awk) runs the blocked script"
mkfix; rm -f "$FX/ran-marker"
"$FX/pysh" "$FX/script.sh" & chk C2 $! "NEW: patched dash copy runs the blocked script"

kill "$DPID" 2>/dev/null
wait "$DPID" 2>/dev/null
echo "== probe done"
