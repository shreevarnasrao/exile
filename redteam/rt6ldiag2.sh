#!/usr/bin/env bash
# RT6L diagnostic 2: why does BASH_ENV not fire under the daemon? Exact E1 replay
# with stderr captured, plus a no-daemon control in the same shell.
set -u
cd "$(dirname "$0")/.."   # repo checkout root on the VM
BINS=${BINS:-target/debug}
DM=$BINS/lockdownd
FX=/var/lib/lockdown-test/fixtures/rt6l
ST=/var/lib/lockdown-test/rt6l-state
RUN=/var/lib/lockdown-test/rt6l-run
W=/var/lib/lockdown-test/rt6l-work
PATH=/usr/bin:/bin:/usr/sbin:/sbin:$PATH

sha() { sha256sum "$1" | cut -d' ' -f1; }
sudo rm -rf "$FX" "$ST" "$RUN" "$W"
sudo install -d -o "$(id -u)" -g "$(id -g)" /var/lib/lockdown-test
mkdir -p "$FX" "$W"
printf '#!/bin/sh\ntouch %s/m9\nsleep 300\n' "$FX" > "$FX/eu.sh"; chmod 755 "$FX/eu.sh"

# Control first: NO daemon running.
rm -f "$FX/m9"
env BASH_ENV="$FX/eu.sh" /bin/bash -c 'sleep 0.3' 2>"$W/e1-ctl.err"
[ -f "$FX/m9" ] && echo "EVID: no-daemon control: m9 CREATED (bash sourced it)" || {
  echo "EVID: no-daemon control: m9 MISSING"; cat "$W/e1-ctl.err"; }

# Now with the daemon.
LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$W/d.log" 2>&1 &
DPID=$!
for i in $(seq 1 100); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.1; done
echo "EVID: daemon up (pid $DPID)"
python3 redteam/rt6lcli.py "$RUN" '{"req":"hello","protocol":1,"token":"'"$(cat "$RUN/token")"'"}' >/dev/null 2>&1
for i in $(seq 1 120); do
  r=$(python3 redteam/rt6lcli.py "$RUN" '{"req":"get_status"}' 2>/dev/null | tail -1)
  case "$r" in *'"time_ok":true'*) echo "EVID: trusted time ok"; break;; esac
  sleep 1
done
R="{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"dg\",\"name\":\"dg\",\"kind\":\"block\",\"apps\":[{\"path\":\"$FX/eu.sh\",\"name\":\"eu.sh\",\"sha256\":\"$(sha "$FX/eu.sh")\",\"size\":$(stat -c%s "$FX/eu.sh")}]}}}"
echo "create reply: $(python3 redteam/rt6lcli.py "$RUN" "$R" | tail -1)"
echo "start reply: $(python3 redteam/rt6lcli.py "$RUN" '{"req":"change","change":{"op":"start_now","list_id":"dg","minutes":5,"id":"dg-sn"}}' | tail -1)"

rm -f "$FX/m9"
env BASH_ENV="$FX/eu.sh" /bin/bash -c 'printenv BASH_ENV > "$FX/envseen"; sleep 4' 2>"$W/e1.err" &
EP=$!
sleep 2
echo "EVID: mid-run: m9=$([ -f "$FX/m9" ] && echo yes || echo no) envseen=$(cat "$FX/envseen" 2>/dev/null || echo none)"
wait "$EP" 2>/dev/null
echo "EVID: after: m9=$([ -f "$FX/m9" ] && echo yes || echo no) alive-check done"
echo "== e1 stderr:"; cat "$W/e1.err"
echo "== daemon log tail:"; tail -8 "$W/d.log"
kill "$DPID" 2>/dev/null
