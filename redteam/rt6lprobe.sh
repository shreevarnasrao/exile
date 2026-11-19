#!/usr/bin/env bash
# RT6L red team probe (pass 6, Linux). ONE group per call on the test VM:
#   scripts/vm-run.sh rt6l-redteam 'bash redteam/rt6lprobe.sh <GROUP>'
# Groups:
#   A  RT4L-01 (renamed >32 MiB byte-copy) and RT4L-02 (env-var interpreter)
#     re-tests, plus plain matching controls.
#   B  caps and env: 64-file-arg cap vs BASH_ENV, arg-count limits, big files.
#   C  R30 helper folders, R45 lookalikes, token/state reachability.
#   D  loaders, option values, 5 s path cache, size-gate edges, known limits.
# Blocks are 5-minute StartNow (dev cap). Evidence lines start with EVID.
set -u
GROUP=${1:?A|B|C|D}
BINS=${BINS:-target/debug}
DM="$BINS/lockdownd"
FX=/var/lib/lockdown-test/fixtures/rt6l
ST=/var/lib/lockdown-test/rt6l-state
RUN=/var/lib/lockdown-test/rt6l-run
WORK=/var/lib/lockdown-test/rt6l-work
LOG=$WORK/daemon.log

# ---------- one JSON IPC helper ----------
jcall() { # jcall <json> : hello first, then the request; prints the reply line
python3 - "$RUN" "$1" <<'PY'
import json, sys
run = sys.argv[1]
req = json.loads(sys.argv[2])
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(20)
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
print(buf.decode().strip())
PY
}

entry() { # entry <path> [size] -> one JSON app entry; sha256 always, size when "size"
  local p=$1 mode=${2:-size} sz=""
  [ "$mode" = "size" ] && sz=",\"size\":$(stat -c%s "$p")"
  printf '{"path":"%s","name":"%s","sha256":"%s"%s}' "$p" "$(basename "$p")" \
    "$(sha256sum "$p" | cut -d' ' -f1)" "$sz"
}

start_blocks() { # start_blocks <list-id>...
  local l
  for l in "$@"; do
    cli "{\"req\":\"change\",\"change\":{\"op\":\"start_now\",\"list_id\":\"$l\",\"minutes\":5,\"id\":\"rt6l-$l\"}}" >/dev/null
  done
  echo "EVID: blocks started: $*"
}

wait_time() {
  local i r
  for i in $(seq 1 120); do
    r=$(cli '{"req":"get_status"}' 2>/dev/null || echo "")
    case "$r" in *'"time_ok":true'*) echo "EVID: trusted time ok"; return 0;; esac
    sleep 1
  done
  echo "EVID: no trusted time in 120 s"
  return 1
}

mkfix() {
  sudo rm -rf "$FX" "$ST" "$RUN"
  sudo install -d -o "$(id -u)" -g "$(id -g)" /var/lib/lockdown-test
  mkdir -p "$FX" "$FX/d2" "$FX/sub" "$WORK"
  cp /bin/sleep "$FX/game"; cp /bin/sleep "$FX/d2/game"
  cp /bin/bash "$FX/mybash"; cp /bin/bash "$FX/host"
  cp /usr/bin/python3 "$FX/mypy"; cp /usr/bin/python3 "$FX/mypy2"
  mkdir -p "$FX/coll"; cp /bin/sleep "$FX/coll/main"; cp /bin/sleep "$FX/coll/helper"
  for i in $(seq 1 70); do : > "$FX/dum$(printf '%02d' "$i")"; done
  python3 - "$FX" <<'PY'
import os, sys
fx = sys.argv[1]
def put(name, text):
    p = fx + "/" + name
    with open(p, "w") as f:
        f.write(text); f.flush(); os.fsync(f.fileno())
    os.chmod(p, 0o755)
put("script.sh", "#!%s/host\ntouch %s/m2\nsleep 300\n" % (fx, fx))
put("script.py", "#!%s/mypy2\nopen('%s/m3','w').write('x')\ntime.sleep(300)\n" % (fx, fx))
head = "#!/usr/bin/python3\nimport os, time\nopen('%s/m1','w').write('x')\ntime.sleep(300)\n" % fx
pad = "# " + "p" * 70 + "\n"
with open(fx + "/big.py", "w") as f:
    f.write(head)
    while f.tell() < 36_438_016:
        f.write(pad)
    f.flush(); os.fsync(f.fileno())
os.chmod(fx + "/big.py", 0o755)
PY
}

start_daemon() {
  pkill -f 'lockdownd run' 2>/dev/null || true
  sleep 0.3
  LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$LOG" 2>&1 &
  DPID=$!
  for i in $(seq 1 100); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.1; done
  [ -S "$RUN/lockdown.sock" ] || { echo "EVID: FATAL: socket did not appear"; exit 71; }
  echo "EVID: daemon up (pid $DPID)"
}

stop_daemon() {
  pkill -f 'lockdownd run' 2>/dev/null || true
}

markers() { # markers <tag>: report and clear the run markers
  local tag=$1 m found=""
  for m in m1 m2 m3; do
    if [ -f "$FX/$m" ]; then found="$found $m"; rm -f "$FX/$m"; fi
  done
  echo "EVID: $tag markers:${found:- none}"
}

cle markers_clean() {
  rm -f "$FX"/m1 "$FX"/m2 "$FX"/m3
}

# ------------------------------------------------------------- group A
group_a() {
  mkfix; start_daemon
  hello_then \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lbg\",\"name\":\"lbg\",\"kind\":\"block\",\"apps\":[$(entry "$FX/game" size)]}}}" \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lbig\",\"name\":\"lbig\",\"kind\":\"block\",\"apps\":[$(entry "$FX/big.py" size)]}}}" \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lsh\",\"name\":\"lsh\",\"kind\":\"block\",\"apps\":[$(entry "$FX/script.sh" size)]}}}" \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lpy\",\"name\":\"lpy\",\"kind\":\"block\",\"apps\":[$(entry "$FX/script.py" size)]}}}"
  wait_time
  start_blocks lbg lbig lsh lpy
  "$FX/game" 300 &                    chk A1 $! m0 "control: blocked binary direct (expect KILL)"
  cp "$FX/game" "$FX/game-rn"; chmod 755 "$FX/game-rn"
  "$FX/game-rn" 300 &                 chk A2 $! m0 "control: renamed byte-copy of binary (expect KILL)"
  cp "$FX/big.py" "$FX/big-stolen.py"; chmod 755 "$FX/big-stolen.py"
  "$FX/big-stolen.py" &               chk A3 $! m1 "RT4L-01 re-test: renamed 34.75 MiB byte-copy (fresh entry: expect KILL)"
  env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 300' & chk A4 $! m2 "RT4L-02 re-test: BASH_ENV=blocked script (expect KILL)"
  env PYTHONSTARTUP="$FX/script.py" "$FX/mypy" -i & chk A5 $! m3 "RT4L-02 re-test: PYTHONSTARTUP=blocked script (expect KILL)"
  "$FX/mybash" "$FX/script.sh" &      chk A6 $! m2 "RT2-03 re-test: renamed bash runs script (expect KILL)"
  ln -sf "$FX/game" "$FX/game-sym"
  "$FX/game-sym" 300 &                chk A7 $! m0 "control: symlink launch (expect KILL)"
  ln -f "$FX/game" "$FX/game-hard"
  "$FX/game-hard" 300 &               chk A8 $! m0 "control: hard link (expect KILL)"
  echo "== group A done"
}

# ---------- group B ----------
group_b() {
  mkfix; start_daemon
  hello_then \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lbig\",\"name\":\"lbig\",\"kind\":\"block\",\"apps\":[$(entry "$FX/big.py" size)]}}}" \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lsh\",\"name\":\"lsh\",\"kind\":\"block\",\"apps\":[$(entry "$FX/script.sh" size)]}}}"
  wait_time
  start_blocks lbig lsh
  # B1: the arg-FILE cap: 64 EXISTING dummy files named before the env file:
  # the env-file candidate never fits: no hash for the script: run survives? RT6L.
  args=(); for i in $(seq 1 64); do args+=("$FX/dum$(printf '%02d' "$i")"); done
  env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 300; exit 0' "${args[@]}" & \
    chk B1 $! m2 "RT6L: 64 dummy arg files + BASH_ENV=script (cap forces env unread)"
  # B2: 63 dummies only: the env file lands inside the cap: KILL expected.
  args=(); for i in $(seq 1 63); do args+=("$FX/dum$(printf '%02d' "$i")"); done
  env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 300; exit 0' "${args[@]}" & \
    chk B2 $! m2 "control: 63 dummies + BASH_ENV (env file inside the cap: expect KILL)"
  # B3: a long filler-word command line does NOT stop the env read.
  args=(); for i in $(seq 1 1200); do args+=("w$i"); done
  env BASH_ENV="$FX/script.sh" /bin/bash -c 'sleep 300' "${args[@]}" & \
    chk B3 $! m2 "1200 filler args + BASH_ENV=script (env read is separate: expect KILL)"
  # B4: the blocked script named at cmdline position > 1024 (beyond MAX_ARG_ARGS):
  "$FX/mypy" $(for i in $(seq 1 1100); do echo -n "$FX/dum0$i "; done) "$FX/script.py" & \
    chk B4 $! m3 "blocked script at cmdline pos 1101 (past the 1024 arg cap: expect RUN?)"
  echo "== group B done"
}

# ---------- group C ----------
group_c() {
  mkfix; start_daemon
  hello_then \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lbg\",\"name\":\"lbg\",\"kind\":\"block\",\"apps\":[$(entry "$FX/game" size)]}}}" \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lallow\",\"name\":\"lallow\",\"kind\":\"allow\",\"apps\":[$(entry "$FX/helperdir/main" size)]}}}"
  wait_time
  start_blocks lbg lallow
  "$FX/helperdir/helper" 300 & chk C1 $! m0 "R30: stranger in the allowed app's user-writable dir (expect KILL)"
  "$FX/helperdir/main" 300 &   chk C2 $! m0 "R30: the allowed app itself (expect ALIVE)"
  cp /bin/sleep "$FX/gnome-shell"; chmod 755 "$FX/gnome-shell"
  "$FX/gnome-shell" 300 &      chk C3 $! m0 "R45: user-copy named gnome-shell (expect KILL: name alone is not exempt)"
  if touch /usr/libexec/rt6l-probe 2>/dev/null; then
    echo "EVID: C4 BREAK: wrote into /usr/libexec as a normal user"; rm -f /usr/libexec/lockdown-rt6l-probe
  else
    echo "EVID: C4 hold: /usr/libexec not writable by the user"
  fi
  [ -r "$RUN/token" ] && echo "EVID: C5 known: token readable by any user (R34, RT1-05)" \
                      || echo "EVID: C5 token not readable"
  if [ -r "$ST/state.lds" ] || [ -w "$ST" ]; then
    echo "EVID: C7 UNEXPECTED: state readable/writable"
  else
    echo "EVID: C6 held: state dir closed to the user (R35)"
  fi
  echo "== group C done"
}

# ---------- group D ----------
group_d() {
  mkfix; start_daemon
  hello_then \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lbg\",\"name\":\"lbg\",\"kind\":\"block\",\"apps\":[$(entry "$FX/game" size)]}}}" \
    "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"lsh\",\"name\":\"lsh\",\"kind\":\"block\",\"apps\":[$(entry "$FX/script.sh" size)]}}}"
  wait_time
  start_blocks lbg lsh
  bash < "$FX/script.sh" & chk D1 $! "RT2-02 known: script piped into bash (expect RUN)"
  bash -c "$(cat "$FX/script.sh")" & chk D2 $! "RT2-02 known: eval of the script text (expect RUN)"
  if command -v mawk >/dev/null || command -v awk >/dev/null; then
    AWK=$(command -v awk); cp "$AWK" "$FX/myawk"; chmod 755 "$FX/myawk"
    printf 'BEGIN { system("sleep 300") }\n' > "$FX/script.awk"
    "$FX/myawk" -f "$FX/script.awk" & chk D3 $! "RTF5: unlisted interpreter + blocked awk file (expect KILL via arg-file)"
  fi
  if command -v perl >/dev/null; then
    P=$(command -v perl); cp "$P" "$FX/myperl"; chmod 755 "$FX/myperl"
    printf 'sleep 300;\n' > "$FX/script.pl"
    env PERL5OPT="$FX/script.pl" "$FX/myperl" -e 'sleep 300' & \
      chk D4 $! "RTF8: PERL5OPT=script file (watched env var: expect KILL)"
  fi
  if command -v node >/dev/null; then
    N=$(command -v node); cp "$N" "$FX/mynode"; chmod 755 "$FX/mynode"
    echo "require('$FX/script2.js')" > "$FX/prelude.js"
    env NODE_OPTIONS="--require $FX/script2.js" "$FX/mynode" -e 'setInterval(()=>{},1000)' & \
      chk D5 $! "RTF8: NODE_OPTIONS --require script (watched env var: expect KILL)"
  fi
  echo "== group D done"
}

main() {
  setup
  start_daemon
  prepare_lists
  wait_time
  start_all
  case "$GROUP" in
    A) run_a ;;
    B) run_b ;;
    C) run_c ;;
    D) run_d ;;
  esac
  cleanup
  resultsecho
}

"$@"
