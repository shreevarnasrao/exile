#!/usr/bin/env bash
# package-windows.sh <branch>: make the Windows release artifacts of a committed branch.
#
#   scripts/package-windows.sh <branch>
#
# Nothing builds on this machine. Steps:
#   1. build the release exes on the Windows laptop with
#      scripts/win-run.sh <branch> 'cargo build --release --workspace'
#      (a release BUILD only; a release BLOCK is never started on the laptop);
#   2. scp the three exes from C:/exile-ci/<safe>/target/release/ into dist/win/ here
#      (copy only);
#   3. make dist/Exile-<version>-portable-unsigned.zip with python3 zipfile
#      (the three exes, portable-README.txt, install-service.cmd; no build);
#   4. copy dist/win and packaging/ to a Linux test VM (same host loop as vm-run.sh:
#      hosts from EXILE_VMS, first one that answers; pick by the branch name),
#      install nsis there once when makensis is missing, then run makensis, and
#      copy back dist/Exile-Setup-<version>-unsigned.exe.
# Exit: 0 when both artifacts exist in dist/; each failing step prints its error.
set -eu

branch=${1:?usage: scripts/package-windows.sh <branch>}
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
dist="$repo/dist"
safe=$(printf '%s' "$branch" | tr -c 'A-Za-z0-9._-' '_')

version=$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)
[ -n "$version" ] || {
  echo "package-windows.sh: no version line in Cargo.toml" >&2
  exit 1
}

echo "== [1/4] release build on the Windows laptop =="
scripts/win-run.sh "$branch" 'cargo build --release --workspace'

echo "== [2/4] copy the exes back into dist/win/ =="
mkdir -p "$dist/win"
winhost=${EXILE_WIN:-shree@shreevarna}
wopts=(-i "$HOME/.ssh/win_build" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10)
for exe in exile exiled exilectl; do
  scp -q "${wopts[@]}" "$winhost:C:/exile-ci/$safe/target/release/$exe.exe" "$dist/win/$exe.exe" ||
    { echo "package-windows.sh: cannot copy $exe.exe from the laptop" >&2; exit 70; }
done

# The license files go next to the exes (the zip and the installer take them from here).
cp LICENSE "$dist/win/LICENSE.txt"
cp packaging/THIRD-PARTY-NOTICES.html "$dist/win/THIRD-PARTY-NOTICES.html"

echo "== [3/4] the portable zip (python3 zipfile; no build) =="
mkdir -p "$dist"
zipfile="$dist/Exile-$version-portable-unsigned.zip"
python3 - "$version" "$zipfile" <<'PYEOF'
"""Zip the portable set: the three exes, the README and the install script."""
import os
import sys
import zipfile

version, out_path = sys.argv[1], sys.argv[2]
files = [
    ("dist/win/exile.exe", "exile.exe"),
    ("dist/win/exiled.exe", "exiled.exe"),
    ("dist/win/exilectl.exe", "exilectl.exe"),
    ("packaging/windows/portable-README.txt", "portable-README.txt"),
    ("packaging/windows/install-service.cmd", "install-service.cmd"),
    ("LICENSE", "LICENSE.txt"),
    ("packaging/THIRD-PARTY-NOTICES.html", "THIRD-PARTY-NOTICES.html"),
]
with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
    for src, arcname in files:
        if not os.path.exists(src):
            sys.exit(f"package-windows.sh: missing {src}")
        zf.write(src, arcname)
print(f"wrote {out_path} ({version})")
PYEOF

echo "== [4/4] the Setup installer on a Linux test VM (makensis) =="
# Pick the VM like vm-run.sh does: same host list, same order, first one that answers.
read -r -a vms <<<"${EXILE_VMS:-instabox2 instabox3 instabox4 instabox5 instabox6 instabox7}"
vopts=(-o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=30)
n=${#vms[@]}
start=$(( $(printf '%s' "$branch" | cksum | cut -d' ' -f1) % n ))
vmhost=""
for i in $(seq 0 $(( n - 1 ))); do
  h=${vms[$(( (start + i) % n ))]}
  if timeout 15 ssh "${vopts[@]}" "$h" true >/dev/null 2>&1; then vmhost=$h; break; fi
done
[ -n "$vmhost" ] || {
  echo "package-windows.sh: no test VM answers (tried: ${vms[*]})" >&2
  exit 75
}
echo "vm host: $vmhost"
ssh "${vopts[@]}" "$vmhost" "mkdir -p ~/exile-pkg/$safe/packaging ~/exile-pkg/$safe/dist/win" || exit 70
tar -C "$repo" -cf - packaging dist/win | ssh "${vopts[@]}" "$vmhost" \
  "tar -C ~/exile-pkg/$safe -xf -" || exit 70
ssh "${vopts[@]}" "$vmhost" "
  set -e
  command -v makensis >/dev/null 2>&1 || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nsis
  cd ~/exile-pkg/$safe
  makensis -V2 -DVERSION='$version' -DEXES_SRC=\$PWD/dist/win -DOUTPUT_FILE=\$PWD/dist/Exile-Setup-$version-unsigned.exe packaging/windows/exile.nsi
" || exit 70
scp -q "${vopts[@]}" "$vmhost:~/exile-pkg/$safe/dist/Exile-Setup-$version-unsigned.exe" \
  "$dist/Exile-Setup-$version-unsigned.exe" || exit 70

test -f "$dist/Exile-Setup-$version-unsigned.exe"
test -f "$zipfile"
echo "package-windows.sh: done:"
ls -l "$dist/Exile-Setup-$version-unsigned.exe" "$zipfile"
