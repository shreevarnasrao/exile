#!/usr/bin/env bash
# RT6L diagnostic: does core exec-blocking work at all on this VM?
# Prints the daemon's raw replies to create_list / start_now / get_status,
# then one direct exec of the blocked binary. No product changes.
set -u
cd "$(dirname "$0")/.."   # repo checkout root on the VM
BINS=${BINS:-target/debug}
DM=$BINS/lockdownd
FX=/var/lib/lockdown-test/rt6l-diag
ST=/var/lib/lockdown-test/rt6l-diag-state
RUN=/var/lib/lockdown-test/rt6l-diag-run
W=/var/lib/lockdown-test/rt6l-diag-work
PATH=/usr/bin:/bin:/usr/sbin:/sbin:$PATH

sha() { sha256sum "$1" | cut -d' ' -f1; }

sudo rm -rf "$FX" "$ST" "$RUN" "$W"
sudo install -d -o "$(id -u)" -g "$(id -g)" /var/lib/lockdown-test
mkdir -p "$FX" "$W"
cp /bin/sleep "$FX/sleeper"

LOCKDOWN_STATE_DIR="$ST" LOCKDOWN_RUN_DIR="$RUN" "$DM" run >"$W/d.log" 2>&1 &
DPID=$!
for i in $(seq 1 100); do [ -S "$RUN/lockdown.sock" ] && break; sleep 0.1; done
[ -S "$RUN/lockdown.sock" ] || { echo "EVID: FATAL no socket"; tail -5 "$W/d.log"; exit 71; }
echo "EVID: daemon up (pid $DPID)"

req() { python3 redteam/rt6lcli.py "$RUN" "$1" 2>&1; }
E="{\"path\":\"$FX/sleeper\",\"name\":\"sleeper\",\"sha256\":\"$(sha "$FX/sleeper")\",\"size\":$(stat -c%s "$FX/sleeper")}"
echo "== create_list reply:"; req "{\"req\":\"change\",\"change\":{\"op\":\"create_list\",\"list\":{\"id\":\"dg\",\"name\":\"dg\",\"kind\":\"block\",\"apps\":[$E]}}}"
echo "== start_now reply:";   req "{\"req\":\"change\",\"change\":{\"op\":\"start_now\",\"list_id\":\"dg\",\"minutes\":5,\"id\":\"dg-sn\"}}"
echo "== get_status reply:";  req '{"req":"get_status"}' | head -c 1200; echo
"$FX/sleeper" 60 &
P=$!; sleep 3
if kill -0 "$P" 2>/dev/null; then echo "EVID: diag exec ALIVE (not blocked)"; kill -9 "$P"; else echo "EVID: diag exec DEAD (blocked)"; fi
wait "$P" 2>/dev/null
echo "== daemon log tail:"; tail -15 "$W/d.log"
kill "$DPID" 2>/dev/null
