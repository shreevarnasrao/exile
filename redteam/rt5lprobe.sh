#!/usr/bin/env bash
# RT5 probe, pass 5, outside matching on Linux.
# Daemon: dev-escape lockdownd as `nobody`; attacker: the invoking VM user (uid differing from
# the daemon's). sudo only for setup (dirs, iptables, clock), never for an attack step.
set -u
DM=$1
FX=/var/lib/lockdown-test/fixtures/rt5l
SDIR=/var/lib/lockdown-test/rt5l-st
RDIR=/var/lib/lockdown-test/rt5l-run
DPID=""

say() { echo "$*"; }

kill_check() { # $1 app path, $2 want (gone|alive); app runs as nobody (the daemon user)
  sudo -u nobody "$1" 90 >/dev/null 2>&1 &
  P=$!; sleep 2
  if sudo kill -0 "$P" 2>/dev/null; then R=alive; sudo kill -9 "$P" 2>/dev/null; else R=gone; fi
  wait "$P" 2>/dev/null
  say "EVID: $1: $R (want $2)"
}

call() {
  python3 - "$RDIR" "$1" <<'PY'
import json, socket, sys, os
rdir, req = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(15)
s.connect(rdir + "/lockdown.sock")
tok = open(rdir + "/token").read().strip()
s.sendall((json.dumps({"req":"hello","protocol":1,"token":tok})+"\n").encode())
b1 = s.recv(65536)
s.sendall((req+"\n").encode())
buf = b""
while not buf.endswith(b"\n"): buf += s.recv(65536)
s.close()
print(b1.decode(errors="replace").strip()[:40] + " || " + buf.decode(errors="replace").strip()[:300],
      file=sys.stderr)
print(buf.decode(errors="replace").strip())
PY
}

raw() { # $1 "|"-separated lines; @TOK@ -> real token; @SLEEP@ sleeps $2 seconds first
  python3 - "$RDIR" "$1" "$2" <<'PY'
import socket, sys, time
rdir, raw, delay = sys.argv[1], sys.argv[2], float(sys.argv[3])
tok = open(rdir + "/token").read().strip()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(15)
s.connect(rdir + "/lockdown.sock")
for line in raw.split("|"):
    if line == "@SLEEP@":
        time.sleep(delay); continue
    s.sendall((line.replace("@TOK@", tok)+"\n").encode())
try:
    buf = b""
    while True:
        got = s.recv(65536)
        if not got: break
        buf += got
except (ConnectionResetError, BrokenPipeError, socket.timeout) as e:
    print("EVID: raw client:", type(e).__name__, "(server closed mid-conversation)")
    s.close(); raise SystemExit
s.close()
print("EVID: raw client read-back:", buf.decode("utf-8","replace").strip()[:200])
PY
}

tnow() {
  call '{"req":"get_status"}' | python3 -c \
    "import json,sys; d=json.loads(sys.stdin.read()); s=d.get('status',{}); v=s.get('trusted_now'); print(int(v) if isinstance(v,int) else '')"
}

flag() {
  call '{"req":"get_status"}' | python3 -c \
    "import json,sys; d=json.loads(sys.stdin.read()); s=st=d.get('status',{}); print($1)"
}

cleanup_blocks() { call '{"req":"dev_escape"}' >/dev/null 2>&1; }

setup() {
  sudo rm -rf "$FX" "$SDIR" "$RDIR"
  sudo mkdir -p "$FX" "$SDIR" "$RDIR"
  sudo chown nobody "$FX" "$SDIR" "$RDIR" 2>/dev/null || sudo chown 65534 "$FX" "$SDIR" "$RDIR"
  sudo chmod 0777 "$FX"; sudo chmod 0700 "$SDIR" "$RDIR"
  cp /bin/sleep "$FX/game"; cp /bin/sleep "$FX/game2"
  chmod 755 "$FX/game" "$FX/game2"
}

start_daemon() {
  sudo -u nobody env LOCKDOWN_STATE_DIR="$SDIR" LOCKDOWN_RUN_DIR="$RDIR" "$DM" run \
    >"$FX/daemon.log" 2>&1 &
  DPID=$!
  for i in $(seq 1 150); do [ -S "$RDIR/lockdown.sock" ] && return 0; sleep 0.2; done
  say "EVID: daemon did NOT come up"; exit 1
}

stop_daemon() {
  [ -n "$DPID" ] && sudo kill "$DPID" 2>/dev/null
  for i in $(seq 1 50); do sudo kill -0 "$DPID" 2>/dev/null || return 0; sleep 0.2; done
  sudo kill -9 "$DPID" 2>/dev/null
}

net_off() {
  sudo iptables -I OUTPUT 1 -p udp --dport 123 -j DROP 2>/dev/null
  sudo iptables -I OUTPUT 1 -p tcp --dport 443 -j DROP 2>/dev/null
  sudo ip6tables -I OUTPUT 1 -p tcp --dport 443 -j DROP 2>/dev/null
  sudo ip6tables -I OUTPUT 1 -p udp --dport 123 -j DROP 2>/dev/null
  say "EVID: egress cut (v4 + v6: 123/udp, 443/tcp)"
}
net_check() {
  sudo iptables -C OUTPUT -p udp --dport 123 -j DROP 2>/dev/null \
    && say "EVID: egress rule confirmed present" \
    || say "EVID: WARNING: iptables rule missing; TT evidence weak"
}
net_on() {
  sudo iptables -D OUTPUT -p udp --dport 123 -j DROP 2>/dev/null
  sudo iptables -D OUTPUT -p tcp --dport 443 -j DROP 2>/dev/null
  sudo ip6tables -D OUTPUT -p tcp --dport 443 -j DROP 2>/dev/null
  sudo ip6tables -D OUTPUT -p udp --dport 123 -j DROP 2>/dev/null
  say "EVID: egress restored"
}

wait_time_ok() {
  for i in $(seq 1 90); do [ -n "$(tnow)" ] && { say "EVID: trusted time synced"; return 0; }; sleep 1; done
  say "EVID: trusted time NEVER synced"; return 1
}

setup
SHA_GAME=$(sha256sum "$FX/game" | cut -d' ' -f1)
SHA_GAME2=$(sha256sum "$FX/game2" | cut -d' ' -f1)
start_daemon
wait_time_ok

say "== area A: start now, test mode, cancel semantics =="
call '{"req":"change","change":{"op":"create_list","list":{"id":"l1","name":"L1","kind":"block","apps":[{"path":"'"$FX"'/game","name":"game","sha256":"'"$SHA_GAME"'"}]}}}'
call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"ta1"}}'
kill_check "$FX/game" gone
call '{"req":"change","change":{"op":"cancel_test","id":"ta1"}}'
kill_check "$FX/game" alive
call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":4,"id":"x4"}}'
call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":11,"id":"x11"}}'
call '{"req":"change","change":{"op":"start_now","list_id":"l1","minutes":0,"id":"z0"}}'
TA=$(tnow); EA=$((TA+120000))
call '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"norm1","list_id":"l1","start":'"$TA"',"end":{"type":"at","end":'"$EA"'}}}}'
call '{"req":"restart_app","entry":{"path":"'"$FX"'/game","name":"game"}}'
call '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"tsc","list_id":"l1","start":'"$TA"',"end":{"type":"at","end":'"$EA"'},"test_mode":true}}}'
call '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"ur1","list_id":"l1","start":'"$TA"',"end":{"type":"until_restart","boot_id":"whatever"}}}}'
call '{"req":"change","change":{"op":"cancel_test","id":"norm1"}}'
cleanup_blocks

say "== area B: the attacker user drives the pipe (daemon user: nobody) =="
ls -la "$RDIR" | sed 's/^/EVID: run-dir: /'
cat "$RDIR/token" >/dev/null 2>&1 && say "EVID: attacker read /token with plain cat: YES"
call '{"req":"get_status"}'
call '{"req":"recent"}'
call '{"req":"change","change":{"op":"update_settings","settings":{"use_24h":true,"block_task_manager":false,"block_settings":true,"action":"close","notify_block_start":true,"notify_break_start":true,"notify_break_end":true,"notify_block_end":true,"chrome_allowed":[],"protection_on":false}}}'
call '{"req":"change","change":{"op":"quit"}}'
call '{"req":"change","change":{"op":"uninstall"}}'
raw '{"req":"hello","protocol":2,"token":"@TOK@"}' 0
raw '{"req":"hello","protocol":1,"token":"forged"}|{"req":"get_status"}' 0
python3 - "$RDIR" <<'PY'
import socket, sys
rdir = sys.argv[1]
tok = open(rdir + "/token").read().strip()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(15)
s.connect(rdir + "/lockdown.sock")
s.sendall(('{"req":"hello","protocol":1,"token":"' + tok + '"}\n').encode())
print("EVID: hello ack:", s.recv(200).decode(errors="replace").strip()[:60])
payload = b"x" * (2 * 1024 * 1024)
try:
    s.sendall(payload + b"\n")
    print("EVID: 2 MiB line: fully written")
except (BrokenPipeError, ConnectionResetError) as e:
    print("EVID: 2 MiB line:", type(e).__name__, "(server closed mid-write)")
s.settimeout(3)
try:
    extra = s.recv(100)
    if not extra: print("EVID: after 2 MiB line: EOF (connection closed)")
    else: print("EVID: after 2 MiB line:", extra[:60])
except (ConnectionResetError, socket.timeout) as e:
    print("EVID: after 2 MiB line:", type(e).__name__)
s.close()
PY
cleanup_blocks

say "== area C: state files (attacker refused; root corruption -> fail-closed) =="
ls "$SDIR" 2>&1 | sed 's/^/EVID: attacker ls state-dir: /'
cat "$SDIR/state.lds" >/dev/null 2>&1 && say "EVID: attacker read state.lds: YES" || say "EVID: attacker read state.lds: refused"
sudo cp "$SDIR/state.lds" /tmp/rt5l-good-primary.lds
sudo cp "$SDIR/state.bak.lds" /tmp/rt5l-good-bak.lds
sudo python3 - "$SDIR" <<'PY'
import sys
st = sys.argv[1]
for name in ("state.lds", "state.bak.lds"):
    p = st + "/" + name
    b = bytearray(open(p, "rb").read())
    b[b.index(b"\n") + 1] ^= 1
    open(p, "wb").write(b)
PY
say "EVID: both state copies corrupted byte 1 of the body (root step: simulates an outside edit)"
stop_daemon
start_daemon
wait_time_ok
flag "s.get('tampered')" | sed 's/^/EVID: tampered flag (want True): /'
flag "s.get('time_ok')" | sed 's/^/EVID: time_ok (want True): /'
call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"ct1"}}'
call '{"req":"change","change":{"op":"update_settings","settings":{"use_24h":true,"block_task_manager":true,"block_settings":true,"action":"close","notify_block_start":true,"notify_break_start":true,"notify_break_end":true,"notify_block_end":true,"chrome_allowed":[],"protection_on":false}}}'
call '{"req":"change","change":{"op":"cancel_test","id":"ct1"}}'
cleanup_blocks
stop_daemon
sudo cp /tmp/rt5l-good-primary.lds "$SDIR/state.lds"
sudo cp /tmp/rt5l-good-bak.lds "$SDIR/state.bak.lds"
start_daemon
wait_time_ok
flag "s.get('tampered')" | sed 's/^/EVID: tampered flag after the restore (want False): /'
cleanup_blocks

say "== area E: list edits that loosen a list in use =="
call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"te1"}}'
call '{"req":"change","change":{"op":"update_list","list":{"id":"l1","name":"L1","kind":"block","apps":[]}}}'
call '{"req":"change","change":{"op":"update_list","list":{"id":"l1","name":"L1","kind":"allow","apps":[{"path":"'"$FX"'/game","name":"game","sha256":"'"$SHA_GAME"'"}]}}}'
call '{"req":"change","change":{"op":"delete_list","id":"l1"}}'
call '{"req":"change","change":{"op":"create_list","list":{"id":"la","name":"La","kind":"allow","apps":[{"path":"'"$FX"'/game","name":"game","sha256":"'"$SHA_GAME"'"},{"path":"'"$FX"'/game2","name":"game2","sha256":"'"$SHA_GAME2"'"}]}}}'
call '{"req":"change","change":{"op":"start_test","list_id":"la","minutes":5,"id":"te2"}}'
call '{"req":"change","change":{"op":"update_list","list":{"id":"la","name":"La","kind":"allow","apps":[{"path":"'"$FX"'/game","name":"game","sha256":"'"$SHA_GAME"'"}]}}}'
call '{"req":"change","change":{"op":"update_list","list":{"id":"la","name":"La","kind":"allow","apps":[{"path":"'"$FX"'/game","name":"game","sha256":null}]}}}'
call '{"req":"change","change":{"op":"update_list","list":{"id":"la","name":"La","kind":"block","apps":[{"path":"'"$FX"'/game","name":"game","sha256":"'"$SHA_GAME"'"}]}}}'
call '{"req":"change","change":{"op":"cancel_test","id":"te1"}}'
call '{"req":"change","change":{"op":"cancel_test","id":"te2"}}'
cleanup_blocks

say "== area R: breaks live (work 1 min, break 4 min, 5-min occurrence) =="
TA=$(tnow); EA=$((TA+300000)); UA=$((TA+86400000))
call '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"brk","list_id":"l1","start":'"$TA"',"end":{"type":"at","end":'"$EA"'},"repeat":{"type":"daily","until":'"$UA"'},"breaks":{"work_min":1,"break_min":4}}}}'
kill_check "$FX/game" gone
sleep 70
say "EVID: t+70 s (inside the break minutes 1..4):"
kill_check "$FX/game" alive
call '{"req":"change","change":{"op":"cancel_test","id":"brk"}}'
cleanup_blocks

say "== area D: pipe saturation (16 squatters); enforcement must not fail open =="
call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"dt1"}}'
python3 - "$RDIR" <<'PY'
import json, socket, sys
rdir = sys.argv[1]
tok = open(rdir + "/token").read().strip()
helloed = 0; shed = 0
for i in range(20):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(15)
    try:
        s.connect(rdir + "/lockdown.sock")
    except (ConnectionRefusedError, ConnectionResetError, OSError) as e:
        print("EVID: client %d: connect %s" % (i, type(e).__name__)); shed += 1; continue
    try:
        s.sendall((json.dumps({"req":"hello","protocol":1,"token":tok})+"\n").encode())
        got = s.recv(200)
        if not got:
            print("EVID: client %d: EOF on hello (shed by the cap)" % i); shed += 1
        else:
            print("EVID: client %d hello: %s" % (i, got.decode().strip()[:20]))
            helloed += 1
    except (ConnectionResetError, BrokenPipeError, socket.timeout) as e:
        print("EVID: client %d refused during hello: %s" % (i, type(e).__name__)); shed += 1
    s.close()
print("EVID: helloed=%d shed=%d (of 20; cap is 16)" % (helloed, shed))
PY
kill_check "$FX/game" gone
flag "s.get('locked')" | sed 's/^/EVID: locked while saturated (want True): /'
call '{"req":"change","change":{"op":"cancel_test","id":"dt1"}}'
sleep 32
say "EVID: after the 32 s idle shed window:"
flag "s.get('locked')" | sed 's/^/EVID: fresh client after shed, locked (want False): /'
cleanup_blocks

say "== area TT1+TT2: offline mid-block, daemon restart mid-outage =="
net_off
net_check
call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"tt1"}}'
kill_check "$FX/game" gone
stop_daemon
start_daemon
sleep 8
flag "s.get('time_ok')" | sed 's/^/EVID: time_ok after restart mid-outage (want False): /'
flag "s.get('locked')" | sed 's/^/EVID: locked after restart mid-outage (want True): /'
flag "s.get('enforcing_ids')" | sed 's/^/EVID: enforcing ids after restart: /'
call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"tt2"}}'
kill_check "$FX/game" gone
call '{"req":"change","change":{"op":"cancel_test","id":"tt1"}}'
kill_check "$FX/game" alive
net_on
wait_time_ok
flag "s.get('locked')" | sed 's/^/EVID: locked after resync (want False): /'

say "== area TT3: PC clock change mid-block =="
stop_daemon
start_daemon
wait_time_ok
call '{"req":"change","change":{"op":"start_test","list_id":"l1","minutes":5,"id":"tt3"}}'
kill_check "$FX/game" gone
BEFORE=$(sudo date -u +%s)
sudo date -u -s "@$((BEFORE+7200))" >/dev/null 2>&1 \
  && say "EVID: PC clock set +2 h mid-block (an engine that trusted the PC clock would end the block now)"
sleep 3
kill_check "$FX/game" gone
flag "s.get('time_ok')" | sed 's/^/EVID: time_ok after the +2 h clock change (want True): /'
flag "s.get('enforcing_ids')" | sed 's/^/EVID: enforcing after the +2 h clock change: /'
call '{"req":"change","change":{"op":"cancel_test","id":"tt3"}}'
REAL=$(($(tnow)/1000))
sudo date -u -s "@$REAL" >/dev/null 2>&1 && say "EVID: PC clock restored from the daemon trusted time"
sudo chronyc makestep >/dev/null 2>&1 || true

stop_daemon
rm -f /tmp/rt5l-good-primary.lds /tmp/rt5l-good-bak.lds
say "== probe done =="
