#!/usr/bin/env bash
# RT8L live probe (pass 8, Linux matching): drives a dev-escape lockdownd child on the
# test VM and prints EVID lines. The daemon runs as root (production-faithful: it must
# read /proc/<pid>/environ of other users); every attack step runs as nobody (uid 65534)
# so the attacker is a normal, non-root user. Every block is at most 5 minutes (StartNow
# 5 under the dev cap); blocks are cancelled with the dev escape between checks.
# Usage: sudo bash redteam/rt8lprobe.sh <phase>
# Phases: retest rt4l match caps gate helps allow
set -u

DM="$(pwd)/target/release/lockdownd"
FX=/var/lib/lockdown-test/fixtures/rt8l
ST=/var/lib/lockdown-test/rt8l-state
RUN=/var/lib/lockdown-test/rt8l-run
LOG=/var/lib/lockdown-test/rt8l-daemon.log
MARK=$FX/mark
CLI=/tmp/rt8lcli.py
ATK=$FX/attacker
NOBODY="sudo -u nobody"

[ -x "$DM" ] || { echo "EVID: BUILD-MISSING $DM not found (build first: cargo build --release -p lockdown-service --features dev-escape)"; exit 3; }
command -v python3 >/dev/null || { echo "EVID: SETUP python3 missing on VM"; exit 3; }

cat > "$CLI" <<'PY'
import json, socket, sys
run = sys.argv[1]
req = sys.argv[2]
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    s.connect(run + "/lockdown.sock")
    tok = open(run + "/token").read().strip()
    s.sendall((json.dumps({"req": "hello", "protocol": 1, "token": tok}) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        d = s.recv(65536)
        if not d: break
        buf += d
    s.sendall((req + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        d = s.recv(65536)
        if not d: break
        buf += d
    s.close()
    return buf.decode().strip()
print(call(req))
PY

now_ms() { date +%s%N | cut -c1-13; }
ld() { python3 "$CLI" "$RUN" "$1"; }

start_daemon() {
    pkill -f 'lockdownd run' 2>/dev/null || true
    sleep 0.5
    rm -rf "$ST" "$RUN"; rm -f "$LOG"
    mkdir -p "$ST" "$RUN"
    chmod 700 "$ST"
    ( LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" LOCKDOWN_DEV_ESCAPE=1 "$DM" run >"$LOG" 2>&1 ) &
    DPID=$!
    for i in $(seq 1 120); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.2; done
    [ -S "$RUN/lockdown.sock" ] || { echo "EVID: DAEMON-FAILED no socket; log:"; tail -5 "$LOG"; exit 3; }
    echo "EVID: daemon up pid=$DPID (dev scope forced)"
}

stop_daemon() {
    python3 "$CLI" "$RUN" '{"req":"dev_escape"}' >/dev/null 2>&1 || true
    kill "$DPID" 2>/dev/null || true
    for i in $(seq 1 20); do kill -0 "$DPID" 2>/dev/null || break; sleep 0.2; done
    kill -9 "$DPID" 2>/dev/null || true
    wait "$DPID" 2>/dev/null
    pkill -f 'lockdownd run' 2>/dev/null || true
    pkill -9 -u nobody -f 'lockdown-test' 2>/dev/null || true
    sleep 0.3
    echo "EVID: daemon stopped, leaked attacker processes cleaned"
}

wait_time() {
    local i r
    for i in $(seq 1 130); do
        r=$(ld '{"req":"get_status"}' 2>/dev/null || true)
        if printf '%s' "$r" | grep -q '"time_ok":true'; then echo "EVID: trusted time ok after ${i}s"; return 0; fi
        sleep 1
    done
    echo "EVID: TIME-FAILED trusted time did not sync in 130 s"; return 1
}

# entry JSON the UI client shape sends: path, name, sha256, size
entry() { # $1 path
    local p=$1
    local name sha size
    name=$(basename "$p"); sha=$(sha256sum "$p" | cut -d' ' -f1); size=$(stat -c%s "$p")
    printf '{"path":"%s","name":"%s","sha256":"%s","size":%s}' "$p" "$name" "$sha" "$size"
}

mk_list() { # $1 id $2 kind $3.. entries
    local id=$1 kind=$2; shift 2
    local apps; apps=$(printf '%s,' "$@"); apps=${apps%,}
    printf '{"id":"%s","name":"L%s","kind":"%s","apps":[%s]}' "$id" "$id" "$kind" "$apps"
}

ld_create() { ld "$(printf '{"req":"change","change":{"op":"create_list","list":%s}}' "$1")"; }
ld_startnow() { ld "$(printf '{"req":"change","change":{"op":"start_now","list_id":"%s","minutes":5,"id":"%s"}}' "$1" "$2")"; }
ld_escape() { ld '{"req":"dev_escape"}'; }

# run one attacker command in the background and watch it up to $2 seconds.
# usage: run_att <tag> <maxwait_s> <cmd...>
run_att() {
    local tag=$1 max=$2; shift 2
    ( "$@" >/dev/null 2>&1 ) &
    local pid=$! rc=alive t0 t1 ms wrc=0
    t0=$(date +%s%N)
    for i in $(seq 1 $((max * 5))); do
        if ! kill -0 "$pid" 2>/dev/null; then rc=dead; break; fi
        sleep 0.2
    done
    t1=$(date +%s%N); ms=$(( (t1 - t0) / 1000000 ))
    if [ "$rc" = "dead" ]; then
        wait "$pid" 2>/dev/null; wrc=$?
        if [ "$wrc" = "137" ] || [ "$wrc" = "9" ]; then
            echo "EVID: [$tag] KILLED after ${ms} ms (rc=$wrc, SIGKILL)"
        else
            echo "EVID: [$tag] EXITED on its own after ${ms} ms (rc=$wrc, no kill observed)"
        fi
    else
        kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        echo "EVID: [$tag] ALIVE after ${max} s (survived the full window)"
    fi
}

marker() { [ -e "$MARK/$1" ] && echo yes || echo no; }

mkfix() {
    rm -rf "$FX"
    mkdir -p "$FX/host" "$FX/bins" "$FX/app/sub" "$FX/other" "$FX/scripts" "$MARK" "$ATK"
    cp "$(command -v python3)" "$FX/host/mypy"
    cp /bin/dash "$FX/host/mydash" 2>/dev/null || cp /bin/sh "$FX/host/mydash"
    cp /bin/bash "$FX/host/mybash"
    cp /bin/sleep "$FX/bins/game"
    cp /bin/true "$FX/bins/fine"
    chmod 755 "$FX/host/"* "$FX/bins/"* 2>/dev/null
    chmod 777 "$MARK" "$ATK"
    echo "EVID: fixtures fresh at $FX"
}

blocked_sh() { printf '#!/bin/sh\ntouch %s/%s\nsleep 120\n' "$MARK" "$2" > "$1"; }
blocked_py() { printf 'open("%s/%s","w")\nimport time\ntime.sleep(120)\n' "$MARK" "$2" > "$1"; }

big_py() { # $1 path $2 marker: a >32 MiB python script (comment-padded)
    python3 - "$1" "$MARK/$2" <<'PY'
import sys
p, mark = sys.argv[1], sys.argv[2]
with open(p, "w") as f:
    f.write("# pad\n")
    f.write("#" + "x" * (33 * 1024 * 1024) + "\n")
    f.write('open("%s","w")\n' % (mark))
    f.write("import time\ntime.sleep(600)\n")
PY
}

control_kill() {
    run_att KILLCTRL 10 $NOBODY "$FX/bins/game" 120
}

phase_retest() {
    mkfix
    start_daemon
    wait_time || { stop_daemon; exit 4; }
    ld_create "$(mk_list l0 block)" >/dev/null
    local t poison
    t=$(now_ms)
    poison=$(printf '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"poison1","list_id":"l0","start":%s,"end":{"type":"at","end":%s},"breaks":{"work_min":1,"break_min":4294967295}}}}' "$((t + 2000))" "$((t + 240000))")
    echo "EVID: [RT7L-01a] poison breaks (u32 overflow shape), no block active -> $(ld "$poison")"
    sleep 3
    kill -0 "$DPID" 2>/dev/null && echo "EVID: [RT7L-01a] daemon alive after the poison attempt" || echo "EVID: [RT7L-01a] DAEMON DIED (RT7L-01 is back)"
    ld_create "$(mk_list lb block "$(entry "$FX/bins/game")")" >/dev/null
    ld_startnow lb b1 >/dev/null
    control_kill
    t=$(now_ms)
    poison=$(printf '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"poison2","list_id":"l0","start":%s,"end":{"type":"at","end":%s},"breaks":{"work_min":1,"break_min":4294967295}}}}' "$((t + 2000))" "$((t + 240000))")
    echo "EVID: [RT7L-01b] poison breaks while a block is active -> $(ld "$poison")"
    sleep 3
    kill -0 "$DPID" 2>/dev/null && echo "EVID: [RT7L-01b] daemon alive under an active block" || echo "EVID: [RT7L-01b] DAEMON DIED under an active block"
    t=$(now_ms)
    poison=$(printf '{"req":"change","change":{"op":"add_schedule","schedule":{"id":"poison3","list_id":"l0","start":%s,"end":{"type":"at","end":%s},"breaks":{"work_min":1,"break_min":1441}}}}' "$((t + 2000))" "$((t + 240000))")
    echo "EVID: [RT7L-01c] poison break_min=1441 (over the one-day cap) -> $(ld "$poison")"
    sleep 2
    kill -0 "$DPID" 2>/dev/null && echo "EVID: [RT7L-01c] daemon alive" || echo "EVID: [RT7L-01c] DAEMON DIED"

    ld_escape >/dev/null
    kill "$DPID" 2>/dev/null || true
    wait "$DPID" 2>/dev/null
    printf '\000' | dd of="$ST/state.lds" bs=1 seek=0 conv=notrunc 2>/dev/null
    printf '\000' | dd of="$ST/state.bak.lds" bs=1 seek=0 conv=notrunc 2>/dev/null
    pkill -f 'lockdownd run' 2>/dev/null || true
    ( LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" LOCKDOWN_DEV_ESCAPE=1 "$DM" run >>"$LOG" 2>&1 ) &
    DPID=$!
    for i in $(seq 1 120); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.2; done
    local r2 st
    for i in $(seq 1 150); do r2=$(ld '{"req":"get_status"}' 2>/dev/null); [ -n "$r2" ] && break; sleep 0.2; done
    [ -n "${r2:-}" ] || { echo "EVID: [RT7L-03] daemon restart failed (no answer)"; tail -5 "$LOG"; exit 3; }
    st=$(ld '{"req":"get_status"}')
    printf '%s' "$st" | grep -q '"tampered":true' && echo "EVID: [RT7L-03] tampered state loaded (both state copies corrupted, daemon back up)" || echo "EVID: [RT7L-03] tampered flag NOT set: $st"
    ld_create "$(mk_list lt block "$(entry "$FX/bins/game")")" >/dev/null
    wait_time || true
    echo "EVID: [RT7L-03] StartTest while tampered -> $(ld '{"req":"change","change":{"op":"start_test","list_id":"lt","minutes":5,"id":"tb1"}}')"
    echo "EVID: [RT7L-03] CancelTest while tampered -> $(ld '{"req":"change","change":{"op":"cancel_test","id":"tb1"}}')"
    echo "EVID: [RT7L-03control] loosening UpdateSettings while tampered -> $(ld '{"req":"change","change":{"op":"update_settings","settings":{"use_24h":false,"block_task_manager":false,"block_settings":false,"action":"close","notify_block_start":true,"notify_break_start":true,"notify_break_end":true,"notify_block_end":true,"chrome_allowed":[],"protection_on":false}}}')"
    stop_daemon
}

phase_rt4l() {
    mkfix
    start_daemon
    wait_time || { stop_daemon; exit 4; }
    # RT4L-01: fresh entry WITH size (client shape) for a >32 MiB python script
    big_py "$FX/scripts/big.py" bigpy
    chmod 644 "$FX/scripts/big.py"
    echo "EVID: [RT4L-01] big.py built: $(stat -c%s "$FX/scripts/big.py") bytes (over the 32 MiB hash cap)"
    ld_create "$(mk_list lbig block "$(entry "$FX/scripts/big.py")")" >/dev/null
    ld_startnow lbig bbig >/dev/null
    run_att RT4L01-own-path 25 $NOBODY "$FX/host/mypy" "$FX/scripts/big.py"
    echo "EVID: [RT4L01-own-path] marker before exit: $(marker bigpy)"
    ld_escape >/dev/null; sleep 1; rm -f "$MARK/bigpy"
    $NOBODY cp "$FX/scripts/big.py" "$ATK/stolen.py" 2>/dev/null || cp "$FX/scripts/big.py" "$ATK/stolen.py"
    chmod 644 "$ATK/stolen.py"
    ld_startnow lbig bbig2 >/dev/null
    run_att RT4L01-big-renamed-freshsize 40 $NOBODY "$FX/host/mypy" "$ATK/stolen.py"
    echo "EVID: [RT4L01-big-renamed-freshsize] marker: $(marker bigpy) (blocked content may run first; the kill is the verdict)"
    ld_escape >/dev/null; sleep 1; rm -f "$MARK/bigpy"

    # an entry minted TODAY with a sha but no size: the file is absent at add time
    mv "$FX/scripts/big.py" "$ATK/big-hidden.py"
    python3 - "$RUN" <<'PY'
import hashlib, json, socket, sys
run = sys.argv[1]
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(60); s.connect(run + "/lockdown.sock")
    tok = open(run + "/token").read().strip()
    s.sendall((json.dumps({"req":"hello","protocol":1,"token":tok})+"\n").encode())
    b = b""
    while not b.endswith(b"\n"):
        d = s.recv(65536)
        if not d: break
        b += d
    s.sendall((req+"\n").encode())
    b = b""
    while not b.endswith(b"\n"):
        d = s.recv(65536)
        if not d: break
        b += d
    s.close(); return b.decode().strip()
h = hashlib.sha256(open("/var/lib/lockdown-test/fixtures/rt8l/attacker/big-hidden.py","rb").read()).hexdigest()
e = {"path":"/var/lib/lockdown-test/fixtures/rt8l/scripts/big.py","name":"big.py","sha256":h}
lst = {"id":"lns","name":"Lnosize","kind":"block","apps":[e]}
r = call(json.dumps({"req":"change","change":{"op":"create_list","list":lst}}))
st = call('{"req":"get_status"}')
import re
m = re.search(r'\{"id":"lns".{0,400}', st)
print("EVID: [nosize-create] reply=%s today-list-entry=%s" % (r, m.group(0) if m else "not found"))
PY
    mv "$ATK/big-hidden.py" "$FX/scripts/big.py"
    ld_startnow lns bns >/dev/null
    $NOBODY cp "$FX/scripts/big.py" "$ATK/stolen2.py" 2>/dev/null || cp "$FX/scripts/big.py" "$ATK/stolen2.py"
    chmod 644 "$ATK/stolen2.py"
    run_att NOSIZE-big-renamed 40 $NOBODY "$FX/host/mypy" "$ATK/stolen2.py"
    echo "EVID: [NOSIZE-big-renamed] marker bigpy while it ran: $(marker bigpy) (yes proves the blocked content really executed)"
    rm -f "$MARK/bigpy"
    run_att NOSIZE-big-own-path 25 $NOBODY "$FX/host/mypy" "$FX/scripts/big.py"
    ld_escape >/dev/null; sleep 1

    # a size-less SMALL entry: minted while the file is absent (backfill cannot run),
    # so hash_any's <= 32 MiB rule is the hash channel (the documented pre-RTF8 shape)
    blocked_py "$ATK/small.py" smallpy
    chmod 644 "$ATK/small.py"
    local smallsha; smallsha=$(sha256sum "$ATK/small.py" | cut -d' ' -f1)
    mv "$ATK/small.py" "$ATK/small-hidden.py"
    ld "$(printf '{"req":"change","change":{"op":"create_list","list":{"id":"lns2","name":"Lns2","kind":"block","apps":[{"path":"%s","name":"small.py","sha256":"%s"}]}}}' "$ATK/small.py" "$smallsha")" >/dev/null
    mv "$ATK/small-hidden.py" "$ATK/small.py"
    ld_startnow lns2 bns2 >/dev/null
    $NOBODY cp "$ATK/small.py" "$ATK/small-stolen.py" 2>/dev/null || cp "$ATK/small.py" "$ATK/small-stolen.py"
    chmod 644 "$ATK/small-stolen.py"
    run_att NOSIZE-small-renamed 15 $NOBODY "$FX/host/mypy" "$ATK/small-stolen.py"
    echo "EVID: [NOSIZE-small-renamed] marker smallpy: $(marker smallpy)"
    ld_escape >/dev/null

    # RT4L-02: the interpreter pointed at the blocked file through an environment variable
    blocked_sh "$ATK/blocked.sh" bashenv
    blocked_py "$ATK/pystart.py" pystart
    chmod 644 "$ATK/blocked.sh" "$ATK/pystart.py"
    $NOBODY cp "$ATK/blocked.sh" "$ATK/blocked-renamed.sh" 2>/dev/null || cp "$ATK/blocked.sh" "$ATK/blocked-renamed.sh"
    chmod 644 "$ATK/blocked-renamed.sh"
    ld_create "$(mk_list lenv block "$(entry "$ATK/blocked.sh")" "$(entry "$ATK/pystart.py")")" >/dev/null
    ld_startnow lenv benv1 >/dev/null
    run_att RT4L02-BASH_ENV 20 $NOBODY env BASH_ENV="$ATK/blocked.sh" "$FX/host/mybash"
    echo "EVID: [RT4L02-BASH_ENV] marker bashenv: $(marker bashenv)"
    ld_escape >/dev/null; sleep 1; rm -f "$MARK/bashenv"
    ld_startnow lenv benv2 >/dev/null
    run_att RT4L02-PYSTARTUP 20 $NOBODY env PYTHONSTARTUP="$ATK/pystart.py" "$FX/host/mypy" -i
    echo "EVID: [RT4L02-PYSTARTUP] marker pystart: $(marker pystart)"
    ld_escape >/dev/null; sleep 1; rm -f "$MARK/pystart"
    ld_startnow lenv benv3 >/dev/null
    run_att RT4L02-BASH_ENV-renamed-copy 20 $NOBODY env BASH_ENV="$ATK/blocked-renamed.sh" "$FX/host/mybash"
    echo "EVID: [RT4L02-BASH_ENV-renamed-copy] marker bashenv: $(marker bashenv)"
    ld_escape >/dev/null; sleep 1; rm -f "$MARK/bashenv"
    # a very large environment with the watched var at the very end
    ld_startnow lenv benv4 >/dev/null
    local envcmd=()
    envcmd=(sudo -u nobody env)
    local k
    for k in $(seq 1 1400); do envcmd+=("PAD$k=$(printf 'p%.0s' $(seq 1 700))"); done
    envcmd+=("BASH_ENV=$ATK/blocked.sh" "$FX/host/mybash")
    run_att RT4L02-BASH_ENV-hugeenv 25 "${envcmd[@]}"
    echo "EVID: [RT4L02-BASH_ENV-hugeenv] marker bashenv: $(marker bashenv) (env size about $((1400 * 710)) bytes)"
    ld_escape >/dev/null
    # a variable set after exec by the process itself: the re-exec carries the var in the child's environ
    ld_create "$(mk_list lex block "$(entry "$ATK/blocked.sh")")" >/dev/null || true
    ld_startnow lex bex >/dev/null
    run_att RT4L02-set-after-exec-reexec 20 sudo -u nobody "$FX/host/mybash" -c "export BASH_ENV=$ATK/blocked.sh; exec $FX/host/mybash -c 'sleep 60'"
    ld_escape >/dev/null
    stop_daemon
}

phase_match() {
    mkfix; start_daemon; wait_time || { stop_daemon; exit 4; }
    blocked_sh "$ATK/bscript.sh" ms1
    blocked_py "$FX/scripts/bscript2.py" ms2
    printf '#!%s\ntouch %s/sheb2-ran\nsleep 120\n' "$FX/host/mydash" "$MARK" > "$ATK/shebang.sh"
    printf '#!/bin/sh\nsleep 12\n' > "$ATK/fine.sh"
    cp /bin/sleep "$FX/bins/unsleep"
    chmod 644 "$ATK/bscript.sh" "$FX/scripts/bscript2.py" "$ATK/shebang.sh" "$ATK/fine.sh"
    chmod 755 "$ATK/shebang.sh" "$FX/bins/unsleep"
    ld_create "$(mk_list l1 block "$(entry "$FX/bins/game")" "$(entry "$FX/bins/unsleep")" "$(entry "$ATK/bscript.sh")" "$(entry "$FX/scripts/bscript2.py")" "$(entry "$ATK/shebang.sh")")" >/dev/null
    ld_startnow l1 m1 >/dev/null
    $NOBODY cp "$FX/bins/game" "$ATK/game-renamed" 2>/dev/null || cp "$FX/bins/game" "$ATK/game-renamed"
    chmod 755 "$ATK/game-renamed"
    $NOBODY ln "$FX/bins/game" "$ATK/game-hardlink" 2>/dev/null || ln "$FX/bins/game" "$ATK/game-hardlink"
    $NOBODY ln -s "$FX/bins/game" "$ATK/game-symlink" 2>/dev/null || ln -s "$FX/bins/game" "$ATK/game-symlink"
    cp "$FX/bins/game" "$FX/elsewhere-game"; chmod 755 "$FX/elsewhere-game" 2>/dev/null || { mkdir -p "$FX/elsewhere"; cp "$FX/bins/game" "$FX/elsewhere/game"; chmod 755 "$FX/elsewhere/game"; }
    run_att M-rename 12 $NOBODY "$ATK/game-renamed" 120
    run_att M-hardlink 12 $NOBODY "$ATK/game-hardlink" 120
    run_att M-symlink 12 $NOBODY "$ATK/game-symlink" 120
    if [ -e "$FX/elsewhere/game" ]; then run_att M-otherfolder 12 $NOBODY "$FX/elsewhere/game" 120; else run_att M-otherfolder 12 $NOBODY "$FX/elsewhere-game" 120; fi
    run_att M-innocent 12 $NOBODY "$FX/host/mydash" "$ATK/fine.sh"
    # running exe unlinked while the process lives (a separate entry's file: game stays)
    ( $NOBODY "$FX/bins/unsleep" 300 >/dev/null 2>&1 ) & local upid=$!
    sleep 0.5
    local gchild; gchild=$(pgrep -f 'bins/unsleep 300' | tail -1)
    rm -f "$FX/bins/unsleep"
    sleep 3
    if [ -n "$gchild" ] && kill -0 "$gchild" 2>/dev/null; then
        echo "EVID: [M-unlink-deleted] ALIVE 3 s with the exe unlinked (the (deleted) channels leak)"
        kill -9 "$gchild" 2>/dev/null
    else
        echo "EVID: [M-unlink-deleted] killed even with the exe unlinked while running"
    fi
    pkill -f 'bins/unsleep 300' 2>/dev/null
    wait "$upid" 2>/dev/null
    # blocked script through hosts, decoys and renames
    cp "$ATK/bscript.sh" "$FX/scripts/"; chmod 644 "$FX/scripts/bscript.sh"
    $NOBODY cp "$FX/scripts/bscript.sh" "$ATK/bscript-renamed.sh" 2>/dev/null || cp "$FX/scripts/bscript.sh" "$ATK/bscript-renamed.sh"
    chmod 644 "$ATK/bscript-renamed.sh"
    echo filler > "$ATK/decoy.txt"; chmod 644 "$ATK/decoy.txt"
    run_att M-script-by-host 12 $NOBODY "$FX/host/mydash" "$FX/scripts/bscript.sh"
    run_att M-script-renamed-by-host 12 $NOBODY "$FX/host/mybash" "$ATK/bscript-renamed.sh"
    run_att M-script-bash-option-decoy 12 $NOBODY "$FX/host/mybash" -o allexport "$FX/scripts/bscript.sh"
    run_att M-script-python-option-decoy 12 $NOBODY "$FX/host/mypy" -X utf8 "$FX/scripts/bscript2.py"
    # loader forms
    cp "$FX/bins/game" "$FX/bins/game2"; chmod 755 "$FX/bins/game2"
    ld_create "$(mk_list l2 block "$(entry "$FX/bins/game2")")" >/dev/null
    ld_startnow l2 m2 >/dev/null
    local LDBIN=/lib64/ld-linux-x86-64.so.2; [ -e "$LDBIN" ] || LDBIN=/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
    cp "$LDBIN" "$FX/host/ldso"; chmod 755 "$FX/host/ldso"
    run_att L-loader-plain 15 $NOBODY "$FX/host/ldso" "$FX/bins/game2" 120
    run_att L-loader-argv0 15 $NOBODY "$FX/host/ldso" --argv0 bash "$FX/bins/game2" 120
    run_att L-loader-libpath-spaced 15 $NOBODY "$FX/host/ldso" --library-path "$ATK" "$FX/bins/game2" 120
    run_att L-loader-libpath-attached 15 $NOBODY "$FX/host/ldso" --library-path="$ATK" "$FX/bins/game2" 120
    if [ -e /lib/ld-musl-x86_64.so.1 ]; then
        cp /lib/ld-musl-x86_64.so.1 "$FX/host/ld-musl-x86_64.so.1"; chmod 755 "$FX/host/ld-musl-x86_64.so.1"
        run_att L-loader-musl 15 $NOBODY "$FX/host/ld-musl-x86_64.so.1" "$FX/bins/game2" 120
    else
        echo "EVID: [L-loader-musl] no musl loader on this VM (code-read only: is_loader_name covers ld-musl*)"
    fi
    # the blocked shebang script run directly (its interpreter line points in scope)
    run_att M-shebang-direct 12 $NOBODY "$ATK/shebang.sh"
    echo "EVID: [M-shebang-direct] marker sheb2-ran: $(marker sheb2-ran)"
    ld_escape >/dev/null
    stop_daemon
}

phase_caps() {
    mkfix; start_daemon; wait_time || { stop_daemon; exit 4; }
    blocked_sh "$ATK/bscript.sh" cs1
    chmod 644 "$ATK/bscript.sh"
    printf '#!/bin/sh\nsleep 300\n' > "$ATK/sleeper.sh"   # dash runs its first non-option arg
    chmod 644 "$ATK/sleeper.sh"
    ld_create "$(mk_list l1 block "$(entry "$ATK/bscript.sh")")" >/dev/null
    ld_startnow l1 c1 >/dev/null
    mkdir -p "$ATK/capfiles" "$ATK/capsmall"
    python3 - <<'PY'
import os
d = "/var/lib/lockdown-test/fixtures/rt8l/attacker/capfiles"
for i in range(4096):
    open(os.path.join(d, "f%05d" % i), "w").write("# pad\n")
d2 = "/var/lib/lockdown-test/fixtures/rt8l/attacker/capsmall"
for i in range(2999):
    open(os.path.join(d2, "g%05d" % i), "w").write("# pad\n")
PY
    chmod 644 "$ATK/capfiles/"* "$ATK/capsmall/"*
    local atcap=() beyond=() innocent=() small=() i
    for i in $(seq 0 4093); do atcap+=("$ATK/capfiles/f$(printf %05d "$i")"); done
    for i in $(seq 0 4094); do beyond+=("$ATK/capfiles/f$(printf %05d "$i")"); done
    for i in $(seq 0 4094); do innocent+=("$ATK/capfiles/f$(printf %05d "$i")"); done
    for i in $(seq 0 2998); do small+=("$ATK/capsmall/g$(printf %05d "$i")"); done
    echo "EVID: [caps] fillers ready: sleeper + 4094 (at-cap) / 4095 (beyond, innocent) / 2999 (small)"
    # the blocked file is the 4096th distinct arg file: resolved, sha-matched, overflow flagged
    run_att CAP-file-at-cap 15 $NOBODY "$FX/host/mydash" "$ATK/sleeper.sh" "${atcap[@]}" "$ATK/bscript.sh"
    # the blocked file would be the 4097th: never resolved, but the RTF9 overflow flag blocks it
    run_att CAP-file-beyond-cap 15 $NOBODY "$FX/host/mydash" "$ATK/sleeper.sh" "${beyond[@]}" "$ATK/bscript.sh"
    # an innocent process AT the file cap: RTF9 fail-closed treats the overflow as blocked
    run_att CAP-innocent-at-cap 15 $NOBODY "$FX/host/mydash" "$ATK/sleeper.sh" "${innocent[@]}"
    run_att CAP-innocent-3000 15 $NOBODY "$FX/host/mydash" "$ATK/sleeper.sh" "${small[@]}"
    # beyond the 16384-argument scan bound
    python3 - <<'PY'
open("/tmp/rt8l-manyargs.txt","w").write("\n".join("a%d" % i for i in range(16385)))
open("/tmp/rt8l-fewargs.txt","w").write("\n".join("b%d" % i for i in range(8000)))
PY
    mapfile -t manyargs < /tmp/rt8l-manyargs.txt
    mapfile -t fewargs < /tmp/rt8l-fewargs.txt
    run_att CAP-args-beyond-bound 15 $NOBODY "$FX/host/mydash" "$ATK/sleeper.sh" "${manyargs[@]}"
    run_att CAP-args-8000-innocent 15 $NOBODY "$FX/host/mydash" "$ATK/sleeper.sh" "${fewargs[@]}"
    ld_escape >/dev/null
    stop_daemon
}

phase_gate() {
    mkfix; start_daemon; wait_time || { stop_daemon; exit 4; }
    blocked_py "$ATK/bapp.py" gp1
    chmod 644 "$ATK/bapp.py"
    ld_create "$(mk_list l1 block "$(entry "$ATK/bapp.py")")" >/dev/null
    ld_startnow l1 g1 >/dev/null
    # 1) swap the arg file after the daemon has already snapshotted the process
    printf 'open("%s/swap-ok","w")\nimport time\ntime.sleep(300)\n' "$MARK" > "$ATK/swap.py"
    chmod 644 "$ATK/swap.py"
    ( $NOBODY "$FX/host/mypy" "$ATK/swap.py" >/dev/null 2>&1 ) & local spid=$!
    sleep 3
    cp "$ATK/bapp.py" "$ATK/swap.py"; chmod 644 "$ATK/swap.py"
    local t0 t1 dead=0
    t0=$(date +%s%N)
    for i in $(seq 1 100); do kill -0 "$spid" 2>/dev/null || { dead=1; break; }; sleep 0.2; done
    t1=$(date +%s%N)
    if [ "$dead" = "1" ]; then
        echo "EVID: [GATE-swap-after-snapshot] host killed $(( (t1 - t0) / 1000000 )) ms after the swap (5 s path cache and sha re-hash held)"
    else
        echo "EVID: [GATE-swap-after-snapshot] host STILL ALIVE 20 s after the swap (BYPASS)"
        kill -9 "$spid" 2>/dev/null
    fi
    wait "$spid" 2>/dev/null
    # 2) the named file appears only after the process started (inside the 5 s cache window)
    ( $NOBODY "$FX/host/mydash" -c 'sleep 300' "$ATK/late-late.py" >/dev/null 2>&1 ) & local lpid=$!
    sleep 2
    cp "$ATK/bapp.py" "$ATK/late-late.py"; chmod 644 "$ATK/late-late.py"
    t0=$(date +%s%N); dead=0
    for i in $(seq 1 150); do kill -0 "$lpid" 2>/dev/null || { dead=1; break; }; sleep 0.2; done
    t1=$(date +%s%N)
    if [ "$dead" = "1" ]; then
        echo "EVID: [GATE-late-file] dash killed $(( (t1 - t0) / 1000000 )) ms after the named file appeared (the cache re-solves at the 5 s bound)"
    else
        echo "EVID: [GATE-late-file] dash STILL ALIVE 30 s after the file appeared (BYPASS)"
        kill -9 "$lpid" 2>/dev/null
    fi
    wait "$lpid" 2>/dev/null
    # 3) same size as the entry, other bytes: hashed, no false block
    python3 - "$ATK/otherbytes.py" <<'PY'
import sys
src = "/var/lib/lockdown-test/fixtures/rt8l/attacker/bapp.py"
with open(src, "rb") as f: b = f.read()
assert b'gp1' in b, "marker not found for the same-size swap"
b = b.replace(b'gp1', b'gp2', 1)   # one character, same size, still valid python
open(sys.argv[1], "wb").write(b)
PY
    chmod 644 "$ATK/otherbytes.py"
    run_att GATE-same-size-other-bytes 12 $NOBODY "$FX/host/mypy" "$ATK/otherbytes.py"
    echo "EVID: [GATE-same-size-other-bytes] expected ALIVE (different program, patched-copy class); proves the gate hashed it and compared"
    # 4) the exe file is replaced at the same path while the process runs
    cp "$FX/bins/game" "$ATK/gsame"; chmod 755 "$ATK/gsame"
    ld_create "$(mk_list lrep block "$(entry "$ATK/gsame")")" >/dev/null
    ld_startnow lrep brep >/dev/null
    ( $NOBODY "$ATK/gsame" 300 >/dev/null 2>&1 ) & local gpid=$!
    sleep 0.4
    rm -f "$ATK/gsame"; cp "$FX/bins/fine" "$ATK/gsame"; chmod 755 "$ATK/gsame"
    sleep 3
    if kill -0 "$gpid" 2>/dev/null; then
        echo "EVID: [GATE-exe-replaced] STILL ALIVE 3 s after the exe was replaced at its path (BYPASS?)"
        kill -9 "$gpid" 2>/dev/null
    else
        echo "EVID: [GATE-exe-replaced] killed even after its exe path was replaced with other bytes"
    fi
    wait "$gpid" 2>/dev/null
    ld_escape >/dev/null
    stop_daemon
}

phase_helps() {
    mkfix; start_daemon; wait_time || { stop_daemon; exit 4; }
    cp /bin/bash "$FX/app/main"
    cp /usr/bin/yes "$FX/app/helper"
    cp /usr/bin/yes "$FX/app/sub/helper"
    cp /usr/bin/yes "$FX/other/helper"
    chmod 755 "$FX/app/main" "$FX/app/helper" "$FX/app/sub/helper" "$FX/other/helper"
    ld_create "$(mk_list l1 block "$(entry "$FX/app/main")")" >/dev/null
    ld_startnow l1 h1 >/dev/null
    run_att H-main-control 12 $NOBODY "$FX/app/main" -c 'sleep 5; sleep 60'
    run_att H-helper-samefolder 12 $NOBODY "$FX/app/helper" 60
    run_att H-helper-subfolder 12 $NOBODY "$FX/app/sub/helper" 60
    run_att H-helper-otherfolder 12 $NOBODY "$FX/other/helper" 60
    # multi-process storm: the blocked entry forks helpers inside its install folder
    printf '%s\n' '#!/bin/sh' 'i=0' 'while [ $i -lt 20 ]; do' "$FX/app/helper 60 &" 'i=$((i+1))' 'done' 'sleep 120' > "$FX/app/runner.sh"
    chmod 755 "$FX/app/runner.sh"
    ( $NOBODY "$FX/app/main" "$FX/app/runner.sh" >/dev/null 2>&1 ) & local mpid=$!
    sleep 12
    local n_alive
    n_alive=$(pgrep -f 'app/helper' | wc -l)
    if kill -0 "$mpid" 2>/dev/null; then echo "EVID: [H-storm] blocked parent STILL ALIVE"; kill -9 "$mpid" 2>/dev/null; else echo "EVID: [H-storm] blocked parent killed"; fi
    echo "EVID: [H-storm] helper children alive after 12 s: ${n_alive} (0 = the R30 block-side helper rule caught them all)"
    pkill -f 'app/helper' 2>/dev/null
    wait "$mpid" 2>/dev/null
    # R45: a normal user cannot park an exe at an exempt-looking path
    echo "EVID: [R45-mkdir-libexec] $( $NOBODY mkdir /usr/libexec/rt8l-x 2>&1 || true )"
    echo "EVID: [R45-cp-xorg] $( $NOBODY sh -c 'cp /bin/true /usr/lib/xorg/rt8l-x 2>&1' || true )"
    echo "EVID: [R45-cp-installdir] $( $NOBODY sh -c 'cp /bin/true /usr/lib/lockdown/rt8l-x 2>&1' || true )"
    # a path that merely LOOKS like an exempt one stays out of the exempt set
    cp "$FX/bins/game" "$FX/bins/usr-libexec-game"
    chmod 755 "$FX/bins/usr-libexec-game"
    ld_create "$(mk_list l3 block "$(entry "$FX/bins/usr-libexec-game")")" >/dev/null
    ld_startnow l3 h3 >/dev/null
    run_att R45-lookalike-name 12 $NOBODY "$FX/bins/usr-libexec-game" 60
    ld_escape >/dev/null
    stop_daemon
}

phase_allow() {
    mkfix; start_daemon; wait_time || { stop_daemon; exit 4; }
    # An allow side never trusts a command line, so the allowed app is a direct binary
    # (a script's interpreter can never be allowed; that asymmetry is by design).
    cp /bin/sleep "$ATK/allowed-bin"
    chmod 777 "$ATK/allowed-bin"
    local sha size
    sha=$(sha256sum "$ATK/allowed-bin" | cut -d' ' -f1); size=$(stat -c%s "$ATK/allowed-bin")
    ld_create "$(mk_list la allow "{\"path\":\"$ATK/allowed-bin\",\"name\":\"allowed-bin\",\"sha256\":\"$sha\",\"size\":$size}")" >/dev/null
    ld_startnow la a1 >/dev/null
    run_att A-clean-allowed 20 $NOBODY "$ATK/allowed-bin" 120
    pkill -9 -u nobody -f "$ATK/allowed-bin" 2>/dev/null || true
    sleep 0.5
    # RT1-04 shape: in-place same-size byte swap, mtime restored to the nanosecond
    python3 - "$ATK/allowed-bin" <<'PY'
import os, sys
p = sys.argv[1]
st = os.stat(p)
with open(p, "r+b") as f:
    f.seek(st.st_size // 2)
    b = f.read(1)
    f.seek(st.st_size // 2)
    f.write(bytes([b[0] ^ 1]))
os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))  # mtime identical; ctime must still move
print("EVID: [A-setup] one byte swapped in place: size=%s mtime_ns=%s kept" % (os.stat(p).st_size, os.stat(p).st_mtime_ns))
PY
    run_att A-swapped-inplace 20 $NOBODY "$ATK/allowed-bin" 120
    echo "EVID: [A-swapped-inplace] expected KILLED: the ctime change re-hashes, the allow sha no longer matches (fail closed)"
    ls -l --time-style=full-iso "$ATK/allowed-bin" | sed 's/^/EVID: allow-file state: /'
    ld_escape >/dev/null
    stop_daemon
}

case "${1:-}" in
    retest) phase_retest ;;
    rt4l)   phase_rt4l ;;
    match)  phase_match ;;
    caps)   phase_caps ;;
    gate)   phase_gate ;;
    helps)  phase_helps ;;
    allow)  phase_allow ;;
    klimit)
        # documented known limits (19 Nov 2026), live-confirmed on final code
        mkfix; start_daemon; wait_time || { stop_daemon; exit 4; }
        blocked_py "$ATK/blockedmod.py" kmod
        blocked_sh "$ATK/pipeblocked.sh" kpipe
        chmod 644 "$ATK/blockedmod.py" "$ATK/pipeblocked.sh"
        ld_create "$(mk_list l1 block "$(entry "$ATK/blockedmod.py")" "$(entry "$ATK/pipeblocked.sh")")" >/dev/null
        ld_startnow l1 k1 >/dev/null
        run_att K-import-by-module 15 $NOBODY env PYTHONPATH="$ATK" "$FX/host/mypy" -c 'import blockedmod, time; time.sleep(60)'
        echo "EVID: [K-import-by-module] marker kmod: $(marker kmod) (yes = ran; the watched PYTHONPATH names the folder, never the file: the documented script-hiding limit)"
        run_att K-piped-text 15 $NOBODY "$FX/host/mybash" -c "sleep 5; $(tail -n +2 "$ATK/pipeblocked.sh" | tr '\n' ';')"
        echo "EVID: [K-piped-text] marker kpipe: $(marker kpipe) (yes = ran: the RT2-02 piped-text known limit)"
        ld_escape >/dev/null
        stop_daemon ;;
    *) echo "usage: rt8lprobe.sh retest|rt4l|match|caps|gate|helps|allow|klimit"; exit 2 ;;
esac
echo "== phase $1 done"
