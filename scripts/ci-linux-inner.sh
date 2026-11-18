#!/usr/bin/env bash
# Inner CI script for Linux. Runs on an InstaBox test VM in the repo root,
# started by scripts/ci-linux.sh through scripts/vm-run.sh. Never runs on Omen.
# Steps: apt deps, fmt, clippy, workspace tests (debug), release build, and the
# R40 check that the release lockdownd has no dev escape strings.
# Prints one short line per step and a final "PASS <n> tests" or
# "FAIL <step>: <details>". A failing step does not stop the later steps, so
# the summary shows every failing step. Exits non-zero on any failure.
set -u

if [ ! -f Cargo.toml ]; then
  echo "FAIL ci-linux-inner: run me in the repo root" >&2
  exit 2
fi

tests_passed=0
tests_failed=0
fail_reasons=()

step_fail() {
  # step_fail <name> <details> <log>
  echo "[ci] $1: FAILED: $2"
  if [ -n "$3" ]; then
    printf '%s\n' "$3" | tail -n 15 | sed 's/^/[ci]   /'
  fi
  fail_reasons+=("$1: $2")
}

run_step() {
  # run_step <name> <command...>: run the command with output captured, print
  # one short line, and add the "test result:" counts to the totals.
  local name=$1
  shift
  echo "[ci] $name: $*"
  local log rc counts
  log=$("$@" 2>&1)
  rc=$?
  counts=$(printf '%s\n' "$log" \
    | sed -n 's/^test result:.* \([0-9][0-9]*\) passed;.* \([0-9][0-9]*\) failed;.*/\1 \2/p' \
    | awk '{p+=$1; f+=$2} END{printf "%d %d", p+0, f+0}')
  tests_passed=$((tests_passed + ${counts% *}))
  tests_failed=$((tests_failed + ${counts#* }))
  if [ "$rc" -eq 0 ]; then
    echo "[ci] $name: ok"
  else
    step_fail "$name" "exit $rc" "$log"
  fi
}

# Dependencies: install only what dpkg says is missing.
missing=()
for pkg in libfontconfig1-dev libxkbcommon-dev; do
  dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
done
if [ ${#missing[@]} -eq 0 ]; then
  echo "[ci] deps: ok (libfontconfig1-dev, libxkbcommon-dev present)"
else
  echo "[ci] deps: installing ${missing[*]}"
  dep_log=$(sudo apt-get install -y -qq ${missing[@]+"${missing[@]}"} 2>&1)
  dep_rc=$?
  if [ "$dep_rc" -eq 0 ]; then
    echo "[ci] deps: ok (installed ${missing[*]})"
  else
    step_fail deps "sudo apt-get install ${missing[*]} exit $dep_rc" "$dep_log"
  fi
fi

run_step fmt cargo fmt --all --check
run_step clippy cargo clippy --workspace --all-targets -- -D warnings
run_step test cargo test --workspace --no-fail-fast
# The dev-escape service tests: the real lockdownd against fixtures in the test scope (R47).
run_step test-dev-escape cargo test -p lockdown-service --features dev-escape --no-fail-fast
run_step build-release cargo build --release --workspace

# R40: the release lockdownd binary must not contain the dev escape strings.
r40_bin="${CARGO_TARGET_DIR:-target}/release/lockdownd"
if [ ! -f "$r40_bin" ]; then
  step_fail r40_no_escape_in_release "release binary $r40_bin missing" ""
else
  r40_out=$(grep -c -a -e 'LOCKDOWN_DEV_ESCAPE' -e 'lockdown-test/fixtures' "$r40_bin")
  r40_rc=$?
  # grep -c -a: exit 0 with a count when matches exist, exit 1 with "0" when none.
  if [ "$r40_rc" -eq 0 ] && [ "$r40_out" -gt 0 ]; then
    step_fail r40_no_escape_in_release "$r40_out matching line(s) in $r40_bin" ""
  elif [ "$r40_rc" -ne 1 ] && [ "$r40_out" != 0 ]; then
    step_fail r40_no_escape_in_release "grep on $r40_bin failed, exit $r40_rc" ""
  else
    echo "[ci] r40: ok (no escape strings in release lockdownd)"
  fi
fi

echo "[ci] tests: $tests_passed passed, $tests_failed failed"
if [ ${#fail_reasons[@]} -eq 0 ]; then
  echo "PASS $tests_passed tests"
  exit 0
fi
for reason in ${fail_reasons[@]+"${fail_reasons[@]}"}; do
  echo "FAIL $reason"
done
exit 1
