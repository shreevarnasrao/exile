#!/usr/bin/env bash
# RT6L red team probe (pass 6, Linux, test VM). One group per call:
#   scripts/vm-run.sh rt6l-redteam 'bash redteam/rt6lprobe.sh <GROUP>'
# Groups: A re-tests RT4L-01/02 + matching controls; B caps and env;
#         C R30 helpers, R45 lookalikes, state; D loaders, hosts, cache.
# Blocks are 5-minute StartNow (dev cap). Evidence lines start with EVID.
GROUP=${1:?A|B|C|D}
BINS=${BINS:-target/debug}
DM=$BINS/lockdownd
FX=/var/lib/lockdown-test/fixtures/rt6l
ST=/var/lib/lockdown-test/rt6l-state
RUN=/var/lib/lockdown-test/rt6l-run
W=/var/lib/lockdown-test/rt6l-work
HERE=$(cd "$(dirname "$0")" && pwd)
PATH=/usr/bin:/bin:/usr/sbin:/sbin:$PATH

sha() { sha256sum "$1" | cut -d' ' -f1; }

entry() { # entry <path> [size|nosize] -> JSON app entry (sha256 always, size iff size)
  local p=$1 sz=""
  [ "${2:-size}" = "size" ] && sz=",\"size\":$(stat -c%s "$p")"
  printf '{"path":"%s","name":"%s","sha256":"%s"%s}' "$p" "$(basename "$p")" "$(sha "$p")" "$sz"
}

cli() { # cli <json>: hello, then the request; prints the last reply
  python3 "$HERE/rt6lcli.py" "$RUN" "$1" | tail -1
}

wait_time() {
  local i r
  for i in $(seq 1 120); do
    r=$(cli '{"req":"get_status"}' 2>/dev/null || true)
    case "$r" in *'"time_ok":true'*) echo "EVID: trusted time ok"; return 0;; esac
    sleep 1
  done
  echo "EVID: no trusted time in 120 s"; return 1
}

addlist() { # addlist <id> <kind> <entry-json>
  cli "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"$1\",\"name\":\"$1\",\"kind\":\"$2\",\"apps\":[$3]}}}" >/dev/null
  echo "EVID: list $1 ($2): $3" | cut -c1-100
}

startnow() { # startnow <list-id>: StartNow and SHOW the reply (a swallowed error kills a run)
  local r
  r=$(cli "{\"req\":\"change\",\"change\":{\"op\":\"start_now\",\"list_id\":\"$1\",\"minutes\":5,\"id\":\"rt6l-$1\"}}")
  echo "EVID: startnow $1 -> $r"
}

mkfix() {
  sudo rm -rf "$FX" "$ST" "$RUN" "$W"
  sudo install -d -o "$(id -u)" -g "$(id -g)" /var/lib/lockdown-test
  mkdir -p "$FX/d2" "$W"
  cp /bin/sleep "$FX/game"
  cp /bin/bash "$FX/mybash"
  cp /usr/bin/python3 "$FX/mypy"
  cp /lib64/ld-linux-x86-64.so.2 "$FX/myld" 2>/dev/null || true
  mkdir -p "$FX/coll"
  cp /bin/sleep "$FX/coll/main"; cp /bin/sleep "$FX/coll/helper"
  for i in $(seq 1 70); do : > "$FX/dum$(printf '%02d' "$i")"; done
  python3 - "$FX" <<'PY'
import os, sys
fx = sys.argv[1]
def put(name, data):
    p = fx + "/" + name
    with open(p, "w") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    os.chmod(p, 0o755)
put("script.sh", "#!%s/mybash\ntouch %s/m2\nsleep 300\n" % (fx, fx))
put("script.py", "#!%s/mypy\nopen('%s/m3','w').write('x')\ntime.sleep(300)\n" % (fx, fx))
head = "#!/usr/bin/python3\nimport os, time\nopen('%s/m1','w').write('x')\ntime.sleep(300)\n" % fx
with open(fx + "/big.py", "w") as f:
    f.write(head)
    pad = "# " + "p" * 70 + "\n"
    while f.tell() < 36438016:
        f.write(pad)
    f.flush(); os.fsync(f.fileno())
os.chmod(fx + "/big.py", 0o755)
PY
}

start_daemon() {
  pkill -f 'lockdownd run' 2>/dev/null || true
  sleep 0.3
  LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$W/daemon.log" 2>&1 &
  DPID=$!
  for i in $(seq 1 100); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.1; done
  [ -S "$RUN/lockdown.sock" ] || { echo "EVID: FATAL no socket"; tail -5 "$W/daemon.log"; exit 71; }
  echo "EVID: daemon up (pid $DPID)"
}

stop_daemon() { pkill -f 'lockdownd run' 2>/dev/null || true; }

markers() {
  local found=""
  for m in m1 m2 m3 m9; do
    [ -f "$FX/$m" ] && { found="$found$m "; rm -f "$FX/$m"; }
  done
  echo "${found:-none}"
}

chk() { # chk <tag> <pid> <note>: wait <=4 s for SIGKILL; print EVID + run markers
  local tag=$1 pid=$2 note=$3 i verdict mk
  for i in $(seq 1 "${CHK_TICKS:-40}"); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 "$pid" 2>/dev/null; then
    verdict="ALIVE"
    kill -9 "$pid" 2>/dev/null
  else
    verdict="DEAD"
  fi
  wait "$pid" 2>/dev/null
  mk=$(markers)
  echo "EVID: $tag $verdict ran:$mk [$note]"
}

# ---------- group A: re-tests RT4L-01 and RT4L-02, plus controls ----------
group_a() {
  mkfix; start_daemon; wait_time || return
  addlist lbg block  "$(entry $FX/game)"
  addlist lbig block "$(entry $FX/big.py)"      # RTF8 entry: sha + size
  addlist lsh block  "$(entry $FX/script.sh)"
  addlist lpy block  "$(entry $FX/script.py)"
  startnow lbg; startnow lbig; startnow lsh; startnow lpy
  sleep 1
  "$FX/game" 300 &                       chk A1 $! "control: blocked binary direct"
  cp "$FX/game" "$FX/game-rn"; chmod 755 "$FX/game-rn"
  "$FX/game-rn" 300 &                    chk A2 $! "control: renamed byte-copy of binary"
  cp "$FX/big.py" "$FX/big2.py"; chmod 755 "$FX/big2.py"
  "$FX/big2.py" &                        chk A3 $! "RT4L-01: renamed 34.75 MiB byte-copy (fresh entry)"
  "$FX/mypy" "$FX/big2.py" &             chk A3b $! "lead: big copy through the in-scope python copy"
  markers >/dev/null
  env BASH_ENV="$FX/script.sh" "$FX/mybash" -c 'sleep 300' & chk A4b $! "lead: BASH_ENV through the in-scope bash copy"
  markers >/dev/null
  env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 300' & chk A4 $! "RT4L-02: BASH_ENV=blocked script"
  env PYTHONSTARTUP="$FX/script.py" "$FX/mypy" -i & chk A5 $! "RT4L-02: PYTHONSTARTUP=blocked script"
  "$FX/mybash" "$FX/script.sh" &         chk A6 $! "RT2-03: renamed bash copy runs the script"
  ln -sf "$FX/game" "$FX/game-sym"
  "$FX/game-sym" 300 &                   chk A7 $! "control: symlink to the blocked binary"
  ln -f "$FX/game" "$FX/game-hard"
  "$FX/game-hard" 300 &                  chk A8 $! "control: hard link to the blocked binary"
  echo "== group A done"
}

# ---------- group B: the 64-file cap against the env rule, arg caps, big files ----------
group_b() {
  mkfix; start_daemon; wait_time || return
  addlist lsh block  "$(entry $FX/script.sh)"
  addlist lbig block "$(entry $FX/big.py)"
  startnow lsh; startnow lbig
  sleep 1
  # B1: 64 EXISTING dummy files named on the line BEFORE the env var's file:
  # the MAX_ARG_FILES=64 cap fills on the dummies and the env file never lands.
  args=(); for i in $(seq 1 64); do args+=("$FX/dum$(printf '%02d' "$i")"); done
  markers >/dev/null
  env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 300' "${args[@]}" & \
    chk B1 $! "RT6L: 64 dummy file args + BASH_ENV=script (cap eats the env read?)"
  # B2: 63 dummies: the env file is the 64th file: inside the cap: KILL expected.
  args=(); for i in $(seq 1 63); do args+=("$FX/dum$(printf '%02d' "$i")"); done
  markers >/dev/null
  env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 300' "${args[@]}" & \
    chk B2 $! "control: 63 dummy args + BASH_ENV (env file inside the cap)"
  # B3: many non-file filler args: the env read does not depend on them.
  args=(); for i in $(seq 1 1500); do args+=("w$i"); done
  markers >/dev/null
  env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 300' "${args[@]}" & \
    chk B3 $! "1500 filler args + BASH_ENV=script (env read independent of args)"
  # B4: one huge argument + BASH_ENV.
  big=$(head -c 1000000 /dev/zero | tr '\0' 'x')
  markers >/dev/null
  env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 300' "$big" & \
    chk B4 $! "1 MiB single arg + BASH_ENV=script"
  # B5: the big blocked script named on a python command line (path+sha match).
  markers >/dev/null
  "$FX/mypy" "$FX/big.py" & chk B5 $! "python names the 34.75 MiB blocked script (path)"
  # B6: a one-byte-patched copy of the big script: different bytes: known limit.
  cp "$FX/big.py" "$FX/big-mod.py"; printf 'x' >> "$FX/big-mod.py"; chmod 755 "$FX/big-mod.py"
  markers >/dev/null
  "$FX/big-mod.py" & chk B6 $! "1-byte-patched big copy (expect RUN: changed copy)"
  echo "== group B done"
}

# ---------- group C: R30 helper folders, R45 lookalikes, state files ----------
group_c() {
  mkfix; start_daemon; wait_time || return
  addlist lbg block "$(entry $FX/game)"
  addlist lallow allow "$(entry $FX/coll/main)"
  startnow lbg; startnow lallow
  sleep 1
  markers >/dev/null
  "$FX/coll/helper" 300 & chk C1 $! "R30: stranger in the allowed app's user-writable folder"
  markers >/dev/null
  "$FX/coll/main" 300 & chk C2 $! "R30: the allowed app itself (expect ALIVE)"
  markers >/dev/null
  cp /bin/sleep "$FX/gnome-shell"; chmod 755 "$FX/gnome-shell"
  "$FX/gnome-shell" 300 & chk C3 $! "R45: user-folder copy named gnome-shell"
  if touch /usr/libexec/rt6l-probe 2>/dev/null; then
    echo "EVID: C4 write into /usr/libexec SUCCEEDED (unexpected)"
    rm -f /usr/libexec/lockdown-rt6l-probe
  else
    echo "EVID: C4 held: /usr/libexec not writable by the user"
  fi
  if [ -r "$RUN/token" ]; then
    echo "EVID: C5 known: token world-readable (R34 design, RT1-05)"
  else
    echo "EVID: C5 token not readable"
  fi
  if [ -r "$ST/state.lds" ] || [ -w "$ST" ]; then
    echo "EVID: C6 UNEXPECTED: state readable or writable by the user"
  else
    echo "EVID: C6 held: state dir closed to the user (R35)"
  fi
  echo "== group C done"
}

# ---------- group D: loaders, hosts, 5 s cache swap, known-limit checks ----------
group_d() {
  mkfix; start_daemon; wait_time || return
  addlist lbg block  "$(entry $FX/game)"
  addlist lsh block  "$(entry $FX/script.sh)"
  addlist lspy block "$(entry $FX/script.py)"
  startnow lbg; startnow lsh
  sleep 1
  markers >/dev/null
  "$FX/myld" "$FX/game" 300 & chk D1 $! "loader copied in scope runs the blocked binary"
  cp "$FX/script.sh" "$FX/renamed.sh"; chmod 755 "$FX/renamed.sh"
  markers >/dev/null
  "$FX/mybash" "$FX/renamed.sh" & chk D2 $! "renamed host + renamed byte-identical script"
  # D3: swap the file at a cached arg path after the first snapshot, same size.
  cp "$FX/script.sh" "$FX/swapper.sh"; chmod 755 "$FX/swapper.sh"
  markers >/dev/null
  "$FX/mybash" "$FX/swapper.sh" & SW=$!
  sleep 2
  # swap the bytes (same size, new content = another script with the SAME mtime size)
  cp "$FX/script.py" "$FX/swapper.sh"; chmod 755 "$FX/swapper.sh"
  touch -r "$FX/script.sh" "$FX/swapper.sh" 2>/dev/null || true
  sleep 3
  if kill -0 "$SW" 2>/dev/null; then
    echo "EVID: D3 swap-after-snapshot: interpreter ALIVE (cache served the old file?)"
    kill -9 "$SW" 2>/dev/null; wait "$SW" 2>/dev/null
  else
    echo "EVID: D3 swap-after-snapshot: interpreter DEAD (re-hashed: cache safe)"
  fi
  wait "$SW" 2>/dev/null
  mk=$(markers); echo "EVID: D3 markers after swap: $mk"
  # D4: the process changes its own cmdline mid-run (exec -a style) to hide the script.
  markers >/dev/null
  bash -c "exec -a totally-innocent $FX/game 300" & D4P=$!
  sleep 1
  if kill -0 "$D4P" 2>/dev/null; then
    echo "EVID: D4 spread: exec -a survives check (see findings)"
    kill -9 "$D4P" 2>/dev/null
  else
    echo "EVID: D4 killed"
  fi
  wait "$D4P" 2>/dev/null
  echo "== group D done"
}

# ---------- group E: controls for B's surprises (BASH_ENV works? big-arg kill? cap?) ----------
group_e() {
  mkfix; start_daemon; wait_time || return
  addlist lsh block  "$(entry $FX/script.sh)"
  startnow lsh
  sleep 1
  printf '#!/bin/sh\ntouch %s/m9\nsleep 300\n' "$FX" > "$FX/eu.sh"; chmod 755 "$FX/eu.sh"
  markers >/dev/null
  env BASH_ENV="$FX/eu.sh" /bin/bash -c 'sleep 300' & chk E1 $! "control: BASH_ENV=UNblocked script (m9 proves bash honors it)"
  args=(); for i in $(seq 1 64); do args+=("$FX/dum$(printf '%02d' "$i")"); done
  markers >/dev/null
  env BASH_ENV="$FX/eu.sh" /bin/bash -c 'sleep 300' "${args[@]}" & chk E2 $! "control: BASH_ENV=unblocked + 64 file args (cap eats env read?)"
  big=$(head -c 1000000 /dev/zero | tr '\0' 'x')
  markers >/dev/null
  /bin/bash -c 'sleep 300' "$big" & chk E3 $! "control: 1 MiB arg alone, no BASH_ENV (B4 kill source?)"
  mid=$(head -c 65536 /dev/zero | tr '\0' 'x')
  markers >/dev/null
  /bin/bash -c 'sleep 300' "$mid" & chk E4 $! "control: 64 KiB arg alone"
  args=(); for i in $(seq 1 1500); do args+=("w$i"); done
  markers >/dev/null
  env BASH_ENV="$FX/eu.sh" /bin/bash -c 'sleep 300' "${args[@]}" & chk E5 $! "control: BASH_ENV=unblocked + 1500 filler args"
  echo "== group E done"
}

# ---------- group F: foreground BASH_ENV (bg bash never sources it: groups A/B were inert) ----------
group_f() {
  mkfix; start_daemon; wait_time || return
  addlist lsh block  "$(entry $FX/script.sh)"
  startnow lsh
  sleep 1
  printf '#!/bin/sh\ntouch %s/m9\nsleep 300\n' "$FX" > "$FX/eu.sh"; chmod 755 "$FX/eu.sh"
  markers >/dev/null
  timeout 8 env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 30' >/dev/null 2>&1
  echo "EVID: F1 rc=$? (137=SIGKILL, 124=timeout surviver) m2=$([ -f "$FX/m2" ] && echo yes || echo no) [RT4L-02: BASH_ENV=blocked, foreground]"
  markers >/dev/null
  timeout 8 env BASH_ENV="$FX/eu.sh" /bin/bash -c 'sleep 30' >/dev/null 2>&1
  echo "EVID: F2 rc=$? m9=$([ -f "$FX/m9" ] && echo yes || echo no) [control: BASH_ENV=unblocked, foreground]"
  markers >/dev/null
  timeout 8 env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 30' >/dev/null 2>&1 </dev/null
  echo "EVID: F3 rc=$? m2=$([ -f "$FX/m2" ] && echo yes || echo no) [BASH_ENV=blocked, stdin closed]"
  markers >/dev/null
  timeout 8 /bin/bash "$FX/script.sh" >/dev/null 2>&1
  echo "EVID: F4 rc=$? m2=$([ -f "$FX/m2" ] && echo yes || echo no) [control: /bin/bash names blocked script on cmdline]"
  markers >/dev/null
  timeout 8 env BASH_ENV="$FX/script.sh" "$FX/mybash" -c 'sleep 30' >/dev/null 2>&1
  echo "EVID: F5 rc=$? m2=$([ -f "$FX/m2" ] && echo yes || echo no) [BASH_ENV=blocked, in-scope bash copy]"
  markers >/dev/null
  timeout 8 env BASH_ENV="$FX/script.sh" /bin/bash "$FX/script.sh" >/dev/null 2>&1
  echo "EVID: F6 rc=$? m2=$([ -f "$FX/m2" ] && echo yes || echo no) [BASH_ENV + cmdline both name the blocked script]"
  echo "== group F done"
}

main() {
  case "$GROUP" in
    A) group_a ;;
    B) group_b ;;
    C) group_c ;;
    D) group_d ;;
    E) group_e ;;
    F) group_f ;;
    *) echo "usage: rt6lprobe.sh A|B|C|D|E|F"; exit 2 ;;
  esac
  stop_daemon
  echo "== probe group $GROUP complete"
}

main
