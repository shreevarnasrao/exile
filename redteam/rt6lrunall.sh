#!/usr/bin/env bash
# RT6L pass-6 runner on the VM: every group, in order, one session each.
# Output goes to full.log on the VM and stdout is mirrored for capture.
cd "$(dirname "$0")/.." || exit 71
BINS=${BINS:-target/debug}
export BINS
echo "== RT6L pass 6 run started $(date -u +%FT%TZ)"
bash redteam/rt6lprobe.sh A || echo "EVID: group A exit nonzero"
sleep 2
bash redteam/rt6lprobe.sh B || echo "EVID: group B exit nonzero"
sleep 2
bash redteam/rt6lprobe.sh C || echo "EVID: group C exit nonzero"
sleep 2
bash redteam/rt6lprobe.sh D || echo "EVID: group D exit nonzero"
sleep 2
bash redteam/rt6lprobe.sh F || echo "EVID: group F exit nonzero"
echo "== RT6L pass 6 run finished $(date -u +%FT%TZ)"
