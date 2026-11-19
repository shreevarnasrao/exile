#!/usr/bin/env bash
# RT3 probe (pass 3): re-test RT2-01 / RT2-03 live, then probe the new pass-2 code
# (host_kind, loader_target, script_target, host_hashes). Drive a dev-escape lockdownd
# child; print EVID lines. No product code is touched.
# Usage: bash redteam/rt3probe.sh /path/to/lockdownd
set -u
DM=$1
FX=/var/lib/lockdown-test/fixtures/rt3p
ST=/var/lib/lockdown-test/rt3p-state
RUN=/var/lib/lockdown-test/rt3p-run
HERE=$(cd "$(dirname "$0")" && pwd)
CLI="python3 $HERE/rt3cli.py $RUN"

sudo install -d -o "$USER" /var/lib/lockdown-test 2>/dev/null || true
pkill -f 'lockdownd run' 2>/dev/null || true
sleep 0.5
rm -rf "$FX" "$ST" "$RUN"
mkdir -p "$FX"

SLEEP=/bin/sleep; [ -f /bin/sleep ] || SLEEP=/usr/bin/sleep
DASH=$(readlink -f "$([ -x /usr/bin/dash ] && echo /usr/bin/dash || echo /bin/sh)")
BASHD=$(readlink -f /bin/bash)
LD=$(readlink -f /lib64/ld-linux-x86-64.so.2)
PY=$(readlink -f /usr/bin/python3)

# The fixture. Every host copy and the loader copy exist BEFORE the daemon starts,
# so the at-start host hash set is the only thing that can tell them from the real
# system files. main/stranger come from tail, so no sha collides with game (sleep).
mkfix() {
  rm -f "$FX"/script*.* "$FX"/renamed*.sh "$FX"/game "$FX"/main "$FX"/stranger 2>/dev/null
  cp "$DASH"  "$FX/host"
  cp "$BASHD" "$FX/mybash"
  cp "$PY"    "$FX/mypython"
  cp "$LD"    "$FX/myld"
  cp "$SLEEP" "$FX/game"
  printf '#!%s\ntouch %s/ran-marker\nsleep 300\n' "$FX/host" "$FX" > "$FX/script.sh"
  printf 'BEGIN { system("touch %s/ran-marker"); system("sleep 300") }\n' "$FX" > "$FX/script.awk"
  printf 'import os\nos.system("touch %s/ran-marker")\nos.system("sleep 300")\n' "$FX" > "$FX/script.py"
  # A patched (one appended byte) copy of a system interpreter, made BEFORE start:
  # still a working dash, but with a hash the at-start set never held.
  cp "$DASH" "$FX/pysh"
  printf 'x' >> "$FX/pysh"
  chmod 755 "$FX/host" "$FX/mybash" "$FX/mypython" "$FX/myld" "$FX/game" \
            "$FX/pysh" "$FX/script.sh" 2>/dev/null || true
  sleep 0.05
}

# liveness: poll for 4 s, then report KILLED (SIGKILL), ALIVE, or EXITED (self exit).
chk() { # chk <tag> <pid> <note>
  local tag=$1 pid=$2 note=$3 i rc
  for i in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$pid" 2>/dev/null; then
    echo "EVID: $tag ALIVE exe=$(readlink "/proc/$pid/exe" 2>/dev/null || echo gone) cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-80) [$note]"
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  else
    wait "$pid" 2>/dev/null; rc=$?
    if [ "$rc" = "137" ] || [ "$rc" = "9" ]; then
      echo "EVID: $tag KILLED [$note]"
    else
      echo "EVID: $tag EXITED-OWN rc=$rc [$note]"
    fi
  fi
}

# Daemon start.
LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$FX/daemon.log" 2>&1 &
DPID=$!
for i in $(seq 1 150); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.2; done
echo "EVID: daemon up (pid $DPID) loader=$LD"
echo "EVID: sha bash=$(sha256sum "$BASHD" | cut -c1-16) ld=$(sha256sum "$LD" | cut -c1-16) awk=$(sha256sum "$(readlink -f /usr/bin/awk)" | cut -c1-16)"

# Lists (entries carry path+name+sha like the client would store).
mkfix
sha() { sha256sum "$1" | cut -d' ' -f1; }
main=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"Game","kind":"block","apps":[{"path":"%s","name":"game","sha256":"%s"}]}}}' "$FX/game" "$(sha "$FX/game")")
lscr=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l2","name":"Scr","kind":"block","apps":[{"path":"%s","name":"script.sh","sha256":"%s"}]}}}' "$FX/script.sh" "$(sha "$FX/script.sh")")
lawk=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l3","name":"Awk","kind":"block","apps":[{"path":"%s","name":"script.awk","sha256":"%s"}]}}}' "$FX/script.awk" "$(sha "$FX/script.awk")")
lpy=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l4","name":"Py","kind":"block","apps":[{"path":"%s","name":"script.py","sha256":"%s"}]}}}' "$FX/script.py" "$(sha "$FX/script.py")")
for l in "$main" "$lscr" "$lawk" "$lpy"; do $CLI "$l" >/dev/null; done

# Wait for trusted time (R26 refuses any block before it), then start four 5 min blocks.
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
for lst in l1 l2 l3 l4; do
  $CLI "{\"req\":\"change\",\"change\":{\"op\":\"start_now\",\"list_id\":\"$lst\",\"minutes\":5,\"id\":\"rt3-$lst\"}}" | tail -1
done
sleep 0.6

##### CASE A: RT2-01 retest (the ELF loader) #####
echo "-- CASE A: RT2-01 retest"
mkfix
"$FX/game" 300 & chk A1 $! "control: direct run of blocked copy"
mkfix
/lib64/ld-linux-x86-64.so.2 "$FX/game" 300 & chk A2 $! "RT2-01 retest: ORIGINAL loader runs blocked copy"
mkfix
"$FX/myld" "$FX/game" 300 & chk A3 $! "RT2-01 fix check: copied loader, plain args"
mkfix
"$FX/myld" --library-path "$FX" "$FX/game" 300 & chk A4 $! "NEW: copied loader with --library-path value opt"
mkfix
"$FX/myld" --argv0 somename "$FX/game" 300 & chk A5 $! "NEW: copied loader with --argv0 value opt"
mkfix
/lib64/ld-linux-x86-64.so.2 --library-path "$FX" "$FX/game" 300 & chk A6 $! "control: ORIGINAL loader with value opt (outside dev scope, note only)"
mkfix
"$FX/myld" "--library-path=$FX" "$FX/game" 300 & chk A7 $! "control: copied loader, ATTACHED --library-path=value form"
mkfix
cp "$LD" "$FX/ld-linux-x86-64.so.2"
"$FX/ld-linux-x86-64.so.2" "$FX/game" 300 & chk A2b $! "RT2-01 retest: loader UNDER ITS OWN NAME, copied in scope"
mkfix
cp "$LD" "$FX/ld-linux-x86-64.so.2"
"$FX/ld-linux-x86-64.so.2" --library-path "$FX" "$FX/game" 300 & chk A2c $! "RT2-01 fix check: loader's own name with spaced value opt"

##### CASE B: RT2-03 retest (renamed interpreter) #####
echo "-- CASE B: RT2-03 retest"
mkfix; rm -f "$FX/ran-marker"
"$FX/host" "$FX/script.sh" & chk B1 $! "control: dash-copy host runs the blocked script"
mkfix; rm -f "$FX/ran-marker"
"$FX/mybash" "$FX/script.sh" & chk B2 $! "RT2-03 retest: renamed copied bash runs the blocked script"
mkfix; rm -f "$FX/ran-marker"
cp "$FX/script.sh" "$FX/renamed.sh"
"$FX/host" "$FX/renamed.sh" & chk B3 $! "NEW: blocked script RENAMED (identical bytes), same host"
mkfix; rm -f "$FX/ran-marker"
cp "$FX/script.sh" "$FX/renamed2.sh"
"$FX/mybash" "$FX/renamed2.sh" & chk B4 $! "NEW: renamed script via renamed bash"
mkfix; rm -f "$FX/ran-marker"
ln -f "$FX/script.sh" "$FX/hard.lnk" 2>/dev/null || cp "$FX/script.sh" "$FX/hard.lnk"
"$FX/host" "$FX/hard.lnk" & chk B5 $! "NEW: HARD LINK of the blocked script (same inode+sha)"
rm -f "$FX/ran-marker"
[ -f "$FX/ran-marker" ] && echo "EVID: marker left over" || true

##### CASE C: unlisted / patched interpreters #####
echo "-- CASE C: unlisted and patched hosts"
mkfix; rm -f "$FX/ran-marker"
/usr/bin/awk -f "$FX/script.awk" & chk C1 $! "awk real path: OUTSIDE dev scope, note only"
mkfix; rm -f "$FX/ran-marker"
cp "$(readlink -f /usr/bin/awk)" "$FX/myawk"
"$FX/myawk" -f "$FX/script.awk" & chk C1b $! "NEW: unlisted interpreter copy (awk) runs the blocked script"
mkfix; rm -f "$FX/ran-marker"
"$FX/pysh" "$FX/script.sh" & chk C2 $! "NEW: patched dash copy (one appended byte) runs the blocked script"

##### CASE D: option-value decoys on listed hosts #####
echo "-- CASE D: option-value decoys"
mkfix; rm -f "$FX/ran-marker"
"$FX/mybash" -o vi "$FX/script.sh" & chk D1 $! "NEW: bash -o <value-option> then blocked script"
mkfix; rm -f "$FX/ran-marker"
"$FX/mypython" -X importtime "$FX/script.py" & chk D2 $! "NEW: python3 -X <value-option> then blocked script"

##### CASE E: RT1-01 re-verify (allow helpers) #####
echo "-- CASE E: allow-list helper re-verify (RT1-01)"
TAIL=$(readlink -f /usr/bin/tail)
cp "$TAIL" "$FX/main"
printf '#!/bin/sh\nsleep 300\n' > "$FX/stranger"; chmod 755 "$FX/stranger"
cp "$TAIL" "$FX/stranger-bin"; chmod 755 "$FX/stranger-bin"
lmain=$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"l5","name":"Main","kind":"allow","apps":[{"path":"%s","name":"main","sha256":"%s"}]}}}' "$FX/main" "$(sha "$FX/main")")
$CLI "$lmain" >/dev/null
$CLI "{\"req\":\"change\",\"change\":{\"op\":\"start_now\",\"list_id\":\"l5\",\"minutes\":5,\"id\":\"rt3-l5\"}}" | tail -1
sleep 0.6
"$FX/stranger-bin" "-f" "/dev/null" & chk E1 $! "RT1-01: stranger next to allowlisted main (same bytes as main)"
"$FX/main" "-f" "/dev/null" & chk E2 $! "positive control: the allowlisted app itself"

kill "$DPID" 2>/dev/null
wait "$DPID" 2>/dev/null
echo "== probe done"
