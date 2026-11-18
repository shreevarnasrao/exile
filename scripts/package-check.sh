#!/usr/bin/env bash
# package-check.sh: the r49_packages_build check of the release artifacts.
# Work in the branch on the VM. No state files anywhere.
set -u

# Cleanup on any failure (the VMs are throwaway test machines; sudo is fine):
# cancel every enforcing test block first, then stop and purge the package.
cleanup_vm() {
  set +e
  for id in $(lockdownctl status 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    print(" ".join(d["status"]["enforcing_ids"]))
except Exception:
    pass'); do
    echo "[check] cleanup: cancel-test $id"
    lockdownctl cancel-test "$id" >/dev/null 2>&1
  done
  sudo systemctl disable --now lockdownd >/dev/null 2>&1
  # A stopped service only holds the door when a state file exists; remove the dir.
  sudo rm -rf /var/lib/lockdown /run/lockdown
  sudo env DEBIAN_FRONTEND=noninteractive apt-get purge -y lockdown >/dev/null 2>&1
  sudo systemctl daemon-reload >/dev/null 2>&1
  rm -f /tmp/lockdown-check-sleep
}

fail_step() {
  echo "FAIL $*"
  exit 1
}

# ---- the inner: run on the VM through vm-run.sh (see the host part below) ----
if [ "${1-}" = "--inner" ]; then
set -e
trap 'rc=$?; [ "$rc" -eq 0 ] || { echo "[check] cleaning the VM after a failure"; cleanup_vm; }; exit $rc' EXIT

if [ ! -f Cargo.toml ]; then
  fail_step "r49_packages_build: run me in the branch checkout (vm-run.sh does)"
fi
version=$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)
echo "[check] r49_packages_build: Lockdown $version"

# 1. rebuild the Linux artifacts the way package-linux does on the VM.
echo "[check] step: bash scripts/package-linux.sh --inner"
bash scripts/package-linux.sh --inner || fail_step "package-linux --inner"
deb=$(ls dist/lockdown_*_*.deb 2>/dev/null | head -1)
appimage=$(ls dist/Lockdown-*x86_64.AppImage 2>/dev/null | head -1)
[ -n "$deb" ] || fail_step "package-linux --inner: no .deb in dist/"
[ -n "$appimage" ] || fail_step "package-linux --inner: no AppImage in dist/"

# 2-3. install the .deb; the service must be active right away. A leftover
# state dir from an earlier run would carry old blocks into this install, so
# the check starts from a clean state (a throwaway test VM; sudo is fine there).
echo "[check] step: install $deb; the service must be active"
sudo systemctl disable --now lockdownd >/dev/null 2>&1 || true
sudo rm -rf /var/lib/lockdown /run/lockdown
sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall "./$deb" ||
  fail_step "apt-get install $deb"
systemctl is-active lockdownd >/dev/null || fail_step "lockdownd is not active after the install"

# 4. the ctl talks to the running service. Give the service's first trusted-time
# refresh room first (its NTP and HTTPS gathers take seconds on a fresh VM).
echo "[check] step: waiting for the trusted time (up to 60 s)"
timed_ok=0
for i in $(seq 1 20); do
  if lockdownctl status 2>/dev/null | grep -q '"time_ok":true'; then
    timed_ok=1
    break
  fi
  # Not /bin/sleep: the r49-check list blocks a copy of /bin/sleep and the
  # enforcer kills by sha256, so the check's own waits must not use that binary.
  python3 -c 'import time; time.sleep(3)'
done
[ "$timed_ok" = 1 ] || fail_step "the trusted time never landed (time_ok stayed false)"
echo "[check] step: lockdownctl status"
lockdownctl status >/dev/null 2>&1 || fail_step "lockdownctl status"

# 5. the R22 core: with an active block, the removal must be refused and the
# package must stay installed (dpkg keeps it when prerm exits 1). The block
# must be a REAL one: is_locked counts non-test schedules only (lock.rs, R31),
# so a start-test block never arms the prerm's refusal. This check uses
# start-now 1 (a real block of one minute) for the refusal, and still runs the
# task's start-test + cancel-test pair as its own sanity step below.
echo "[check] step: create-list + start-now 1 (a real one-minute block)"
cp /bin/sleep /tmp/lockdown-check-sleep
lockdownctl create-list r49-check block /tmp/lockdown-check-sleep >/dev/null 2>&1 ||
  fail_step "lockdownctl create-list"
list_id=$(lockdownctl lists 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
for lst in d["status"]["state"]["lists"]:
    if lst["name"] == "r49-check":
        print(lst["id"])
        break')
[ -n "$list_id" ] || fail_step "the r49-check list id did not come back from lockdownctl lists"
uc=0
lockdownctl uninstall-check >/dev/null 2>&1 || uc=$?
[ "$uc" = 0 ] || fail_step "uninstall-check said $uc before any block started"
lockdownctl start-now "$list_id" 1 >/dev/null 2>&1 || fail_step "lockdownctl start-now $list_id 1"

echo "[check] step: the removal must fail while the real block is active (R22)"
rmrc=0
rmout=$(sudo env DEBIAN_FRONTEND=noninteractive apt-get remove -y lockdown 2>&1) || rmrc=$?
[ "$rmrc" -ne 0 ] || fail_step "apt-get remove succeeded while a block was active (R22 broken)"
printf '%s\n' "$rmout" | grep -qF "Lockdown cannot be removed until every block has ended." ||
  fail_step "the prerm did not print the R22 message; remove said: $rmout"
dpkg-query -W -f='${Status}\n' lockdown 2>/dev/null | grep -qx "install ok installed" ||
  fail_step "the package did not stay installed after the refused removal (R22)"
echo "[check] R22 verified: the removal was refused and the package stayed installed"

# 6. the task's cancel-test step: a TEST-mode block (R31) shows up and
# cancel-test clears it; the test block alone never arms the R22 refusal.
echo "[check] step: start-test 5 + cancel-test"
lockdownctl start-test "$list_id" 5 >/dev/null 2>&1 || fail_step "lockdownctl start-test $list_id 5"
test_ids=$(lockdownctl status 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
for s in d["status"]["state"]["schedules"]:
    if s["test_mode"] and not s.get("cancelled"):
        print(s["id"])')
[ -n "$test_ids" ] || fail_step "no open test-mode schedule after start-test"
for tid in $test_ids; do
  lockdownctl cancel-test "$tid" >/dev/null 2>&1 || fail_step "lockdownctl cancel-test $tid"
done
echo "[check] start-test 5 + cancel-test ok (cancelled: $test_ids)"

# 7. once the real block's minute has run out and the cancelled test block is
# no longer enforcing either, the removal succeeds and the service goes with
# the package. The wait stops when the engine itself enforces nothing at all
# (enforcing_ids empty) AND the uninstall-check answers 0.
echo "[check] step: waiting for every block to end (up to 120 s)"
ended=0
for i in $(seq 1 30); do
  n_enf=$(lockdownctl status 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(len(d["status"]["enforcing_ids"]))' 2>/dev/null)
  uc=0
  lockdownctl uninstall-check >/dev/null 2>&1 || uc=$?
  if [ "$n_enf" = 0 ] && [ "$uc" = 0 ]; then
    ended=1
    break
  fi
  python3 -c 'import time; time.sleep(4)'
done
[ "$ended" = 1 ] || fail_step "some block kept enforcing for over 120 s (n_enf=$n_enf, uninstall-check=$uc)"
sudo env DEBIAN_FRONTEND=noninteractive apt-get remove -y lockdown ||
  fail_step "apt-get remove after the block ended"
# A plain `remove` keeps the package's dpkg entry as "deinstall ok config-files"
# (dpkg-query still lists it), so "gone" is checked by the files on disk.
for gone_file in /usr/lib/lockdown/lockdownd /usr/bin/lockdown /usr/bin/lockdownctl \
  /lib/systemd/system/lockdownd.service /usr/share/applications/lockdown.desktop \
  /etc/xdg/autostart/lockdown-autostart.desktop; do
  [ ! -e "$gone_file" ] || fail_step "$gone_file survived the removal"
done
dstat=$(dpkg-query -W -f='${db:Status-Abbrev}' lockdown 2>/dev/null)
[ "${dstat%% *}" = "ii" ] || echo "[check] dpkg entry after the removal: '$dstat' (deinstalled: ok)"
if systemctl is-active lockdownd >/dev/null 2>&1; then
  fail_step "lockdownd is still active after the removal"
fi
[ ! -e /lib/systemd/system/lockdownd.service ] ||
  fail_step "the unit file survived the removal"
rm -f /tmp/lockdown-check-sleep

# 8. the AppImage under APPIMAGE_EXTRACT_AND_RUN=1 (VMs without FUSE run too).
echo "[check] step: the AppImage answers --ctl --help"
arc=0
apphelp=$(APPIMAGE_EXTRACT_AND_RUN=1 "./$appimage" --ctl --help 2>&1) || arc=$?
[ "$arc" -eq 2 ] || fail_step "the AppImage --ctl --help exited $arc, wanted 2 (usage exit)"
printf '%s\n' "$apphelp" | grep -qi "usage" || fail_step "the AppImage --ctl printed no usage: $apphelp"

# 9. the Windows outputs, as package-windows.sh put them into dist/ (the same
# artifacts the Windows test machine checks): makensis exits 0 on the same nsi,
# and `file` reports PE32+ for the Setup exe and for every exe in the zip.
winstage="$HOME/lockdown-pkg/$(basename "$PWD")"
[ -f "$winstage/packaging/windows/lockdown.nsi" ] ||
  fail_step "no lockdown.nsi in $winstage (run scripts/package-windows.sh first)"
[ -f "$winstage/dist/win/lockdownd.exe" ] ||
  fail_step "no exes in $winstage/dist/win (run scripts/package-windows.sh first)"
echo "[check] step: makensis on the staged packaging"
command -v makensis >/dev/null 2>&1 ||
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nsis >/dev/null 2>&1
(cd "$winstage" &&
  makensis -V2 -DVERSION="$version" -DEXES_SRC="$PWD/dist/win" \
    -DOUTPUT_FILE="$PWD/dist/Lockdown-Setup-$version-unsigned.exe" \
    packaging/windows/lockdown.nsi >/dev/null) || fail_step "makensis"
setup_exe="$winstage/dist/Lockdown-Setup-$version-unsigned.exe"
if file "$setup_exe" | grep -qi "PE32+"; then
  echo "[check] step: the Setup exe is PE32+"
else
  fail_step "$setup_exe is not PE32+: $(file "$setup_exe")"
fi
# The Setup exe package-windows shipped (in winout) is the same artifact; when
# it is present, check it too, because it is the file that reaches the user.
shipped_setup="$winstage/winout/Lockdown-Setup-$version-unsigned.exe"
[ -f "$shipped_setup" ] || fail_step "no shipped Setup exe in $winstage/winout (run package-windows first)"
file "$shipped_setup" | grep -qi "PE32+" || fail_step "$(file "$shipped_setup")"
zippath="$winstage/winout/Lockdown-$version-portable-unsigned.zip"
if [ -n "$zippath" ] && [ -f "$zippath" ]; then
  echo "[check] step: the exes inside the portable zip are PE32+"
  python3 - "$zippath" <<'PYEOF' || fail_step "no PE32+ exe inside the portable zip"
import subprocess
import sys
import tempfile
import zipfile

with zipfile.ZipFile(sys.argv[1]) as zf:
    members = [n for n in zf.namelist() if n.endswith(".exe")]
    contents = {n: zf.read(n) for n in members}
assert members, f"no .exe members in {sys.argv[1]}"
stats = []
for member in members:
    with tempfile.NamedTemporaryFile(suffix=".exe") as tf:
        tf.write(contents[member])
        tf.flush()
        out = subprocess.run(["file", "-b", tf.name], capture_output=True, text=True).stdout
    good = "PE32+" in out
    stats.append(f"{member}: {'PE32+ ok' if good else out.strip()}")
    if not good:
        stats.append(f"FAIL the exes inside the portable zip: {member} is not PE32+")
print("\n".join(stats))
sys.exit(1 if any("FAIL" in s for s in stats) else 0)
PYEOF
else
  fail_step "no portable zip on the VM at $zippath (run scripts/package-windows.sh first)"
fi

echo "PASS r49_packages_build"
exit 0
fi

# ------------------------------------------------------------ host part ------
# The convenience wrapper the inner's header promised: stage the Windows
# outputs on the check VM (the same one vm-run.sh picks), then run the inner.
branch=${1:?usage: scripts/package-check.sh <branch>}
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
safe=$(printf '%s' "$branch" | tr -c 'A-Za-z0-9._-' '_')
version=$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)
git show-ref --verify -q "refs/heads/$branch" || {
  echo "package-check.sh: commit the branch $branch first" >&2
  exit 2
}

# The same host loop vm-run.sh uses; the checks must land on the VM that also
# has the Windows staging (~/lockdown-pkg/<safe>/) from package-windows.sh.
read -r -a vms <<<"${LOCKDOWN_VMS:-instabox2 instabox3 instabox4 instabox5 instabox6 instabox7}"
vopts=(-o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=30)
n=${#vms[@]}
start=$(( $(printf '%s' "$branch" | cksum | cut -d' ' -f1) % n ))
vmhost=
for i in $(seq 0 $(( n - 1 ))); do
  h=${vms[$(( (start + i) % n ))]}
  if timeout 15 ssh "${vopts[@]}" "$h" true >/dev/null 2>&1; then vmhost=$h; break; fi
done
[ -n "$vmhost" ] || {
  echo "package-check.sh: no test VM answers (tried: ${vms[*]})" >&2
  exit 75
}

# The check runs on the VM that holds the Windows staging: package-windows.sh
# copied dist/win and packaging/ there (~/lockdown-pkg/$safe/), so send the
# portable zip and the Setup exe to its winout dir before the inner runs.
ssh "${vopts[@]}" "$vmhost" "mkdir -p ~/lockdown-pkg/$safe/winout" || exit 70
scp -q "${vopts[@]}" "$repo/dist/Lockdown-$version-portable-unsigned.zip" \
  "$vmhost:~/lockdown-pkg/$safe/winout/" || exit 70
scp -q "${vopts[@]}" "$repo/dist/Lockdown-Setup-$version-unsigned.exe" \
  "$vmhost:~/lockdown-pkg/$safe/winout/" || exit 70

echo "package-check.sh: running the r49_packages_build check on $vmhost"
scripts/vm-run.sh "$branch" bash scripts/package-check.sh --inner
