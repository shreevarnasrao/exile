#!/usr/bin/env bash
# package-linux.sh <branch>: make the Linux release artifacts (.deb, AppImage).
#
#   scripts/package-linux.sh <branch>                 (runs on THIS machine)
#     -> scripts/vm-run.sh <branch> bash scripts/package-linux.sh --inner
#     -> copies dist/*.deb and dist/*.AppImage from ~/exile/<safe>/dist on
#        the VM into dist/ here.
#
#   bash scripts/package-linux.sh --inner             (runs on the VM only;
#     vm-run.sh calls it inside the branch checkout ~/exile/<safe> with
#     CARGO_TARGET_DIR around it; cargo builds there)
#
# Nothing builds on this machine (Omen): the laptop never runs a release BLOCK
# and Omen never runs cargo. The VM never gets the package installed by this
# script: package-check.sh installs it later.
# Exit: the inner's code, 70 when a copy fails, 75 when no VM answers.
set -u

# ------------------------------------------------------------------- inner ---
if [ "${1-}" = "--inner" ]; then
  # Runs IN the branch checkout on a test VM.
  set -e
  if [ ! -f Cargo.toml ]; then
    echo "FAIL package-linux --inner: run me in the branch checkout (vm-run.sh does)" >&2
    exit 2
  fi
  version=$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)
  arch=$(dpkg --print-architecture 2>/dev/null || echo amd64)
  echo "[pkg] inner: version $version arch $arch"

  # 1. the release build
  echo "[pkg] inner: cargo build --release --workspace"
  cargo build --release --workspace
  bins="${CARGO_TARGET_DIR:-$PWD/target}/release"
  for exe in exile exiled exilectl; do
    [ -x "$bins/$exe" ] || {
      echo "FAIL package-linux --inner: $bins/$exe is missing after the build" >&2
      exit 1
    }
  done

  # 2. the .deb. Depends from dpkg-shlibdeps when available (dpkg-dev is
  # installed once through sudo when missing), else the fixed list.
  fixed_depends="libc6, libfontconfig1, libxkbcommon0"
  depends=""
  if ! command -v dpkg-shlibdeps >/dev/null 2>&1; then
    echo "[pkg] inner: dpkg-shlibdeps missing; installing dpkg-dev once"
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y dpkg-dev >/dev/null
  fi
  if command -v dpkg-shlibdeps >/dev/null 2>&1; then
    depends=$(
      dpkg-shlibdeps -O --ignore-missing-info \
        "$bins/exile" "$bins/exiled" "$bins/exilectl" 2>/dev/null |
        sed -n 's/^shlibs:Depends=//p' | tail -1
    )
  fi
  [ -n "$depends" ] || depends="$fixed_depends"
  # The window loads these at run time (dlopen), so dpkg-shlibdeps cannot see them:
  # without libxkbcommon-x11 the window panics on X11 at start.
  depends="$depends, libxkbcommon-x11-0, libx11-xcb1, libxcursor1, libxi6"
  echo "[pkg] inner: deb Depends: $depends"

  root="$PWD/build/deb-root/exile"
  rm -rf "$PWD/build/deb-root"
  mkdir -p "$root/DEBIAN" \
    "$root/usr/lib/exile" \
    "$root/usr/bin" \
    "$root/lib/systemd/system" \
    "$root/usr/share/applications" \
    "$root/etc/xdg/autostart" \
    "$root/usr/share/icons/hicolor/256x256/apps"
  install -m 0755 "$bins/exiled" "$root/usr/lib/exile/exiled"
  install -m 0755 "$bins/exile" "$root/usr/bin/exile"
  install -m 0755 "$bins/exilectl" "$root/usr/bin/exilectl"
  install -m 0644 packaging/linux/exiled.service \
    "$root/lib/systemd/system/exiled.service"
  install -m 0644 packaging/linux/exile.desktop \
    "$root/usr/share/applications/exile.desktop"
  install -m 0644 packaging/linux/exile-autostart.desktop \
    "$root/etc/xdg/autostart/exile-autostart.desktop"
  install -m 0644 packaging/icon.png \
    "$root/usr/share/icons/hicolor/256x256/apps/exile.png"
  # The licenses: /usr/share/doc/exile/copyright (Debian policy) and the library notices.
  mkdir -p "$root/usr/share/doc/exile"
  install -m 0644 LICENSE "$root/usr/share/doc/exile/copyright"
  install -m 0644 packaging/THIRD-PARTY-NOTICES.html "$root/usr/share/doc/exile/THIRD-PARTY-NOTICES.html"
  sed -e "s|@VERSION@|$version|g" \
    -e "s|@ARCH@|$arch|g" \
    -e "s|@DEPENDS@|$depends|g" \
    packaging/linux/deb/control.in >"$root/DEBIAN/control"
  install -m 0755 packaging/linux/deb/postinst "$root/DEBIAN/postinst"
  install -m 0755 packaging/linux/deb/prerm "$root/DEBIAN/prerm"
  install -m 0755 packaging/linux/deb/postrm "$root/DEBIAN/postrm"
  mkdir -p dist
  deb="dist/exile_${version}_${arch}.deb"
  dpkg-deb --root-owner-group --build "$root" "$deb"
  echo "[pkg] inner: built $deb"

  # 3. the AppImage. Pinned release of AppImage/appimagetool, a tag published
  # more than two weeks before 18 Nov 2026; the sha256 is checked here; the
  # tool is cached in ~/exile/tools on the VM.
  at_tag=1.9.1
  at_sha=ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0
  at_url="https://github.com/AppImage/appimagetool/releases/download/$at_tag/appimagetool-x86_64.AppImage"
  tools_dir="$HOME/exile/tools"
  atool="$tools_dir/appimagetool-$at_tag-x86_64"
  mkdir -p "$tools_dir"
  if [ ! -x "$atool" ]; then
    echo "[pkg] inner: caching appimagetool $at_tag in $tools_dir"
    curl -fsSL --retry 3 -o "$atool" "$at_url"
    printf '%s  %s\n' "$at_sha" "$atool" | sha256sum -c - || {
      echo "FAIL package-linux --inner: appimagetool sha256 mismatch" >&2
      exit 1
    }
    chmod +x "$atool"
  fi
  appdir="$PWD/build/appimage/exile.AppDir"
  rm -rf "$PWD/build/appimage"
  mkdir -p "$appdir/usr/bin" \
    "$appdir/usr/share/applications" \
    "$appdir/usr/share/icons/hicolor/256x256/apps"
  install -m 0755 "$bins/exile" "$appdir/usr/bin/exile"
  install -m 0755 "$bins/exiled" "$appdir/usr/bin/exiled"
  install -m 0755 "$bins/exilectl" "$appdir/usr/bin/exilectl"
  install -m 0644 packaging/linux/exile.desktop \
    "$appdir/usr/share/applications/exile.desktop"
  install -m 0644 packaging/icon.png \
    "$appdir/usr/share/icons/hicolor/256x256/apps/exile.png"
  install -m 0755 packaging/linux/appimage/AppRun "$appdir/AppRun"
  mkdir -p "$appdir/usr/share/doc/exile"
  install -m 0644 LICENSE "$appdir/usr/share/doc/exile/LICENSE"
  install -m 0644 packaging/THIRD-PARTY-NOTICES.html "$appdir/usr/share/doc/exile/THIRD-PARTY-NOTICES.html"
  install -m 0644 packaging/linux/exile.desktop "$appdir/exile.desktop"
  install -m 0644 packaging/icon.png "$appdir/exile.png"
  ln -s exile.png "$appdir/.DirIcon"
  appimage="dist/Exile-$version-x86_64.AppImage"
  APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 "$atool" --no-appstream "$appdir" "$appimage"
  echo "[pkg] inner: built $appimage"
  exit 0
fi

# -------------------------------------------------------------------- host ---
branch=${1:?usage: scripts/package-linux.sh <branch>}
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
safe=$(printf '%s' "$branch" | tr -c 'A-Za-z0-9._-' '_')
git show-ref --verify -q "refs/heads/$branch" || {
  echo "package-linux.sh: commit the branch $branch first" >&2
  exit 2
}
mkdir -p "$repo/dist"

vmlog=$(mktemp)
trap 'rm -f "$vmlog"' EXIT
echo "package-linux.sh: building on a test VM"
if scripts/vm-run.sh "$branch" bash scripts/package-linux.sh --inner 2>"$vmlog"; then
  vmrc=0
else
  vmrc=$?
fi
cat "$vmlog" >&2
[ "$vmrc" -eq 0 ] || {
  echo "package-linux.sh: the inner build failed (exit $vmrc)" >&2
  exit "$vmrc"
}

# The host vm-run ran on is on its "== vm-run on <host>: ..." line.
vmhost=$(sed -n 's/^== vm-run on \([^:]*\):.*/\1/p' "$vmlog" | head -1)
[ -n "$vmhost" ] || {
  echo "package-linux.sh: cannot tell which VM built the artifacts" >&2
  exit 70
}
echo "package-linux.sh: copying the artifacts back from $vmhost"
vopts=(-o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=30)
found=
for remote in $(ssh "${vopts[@]}" "$vmhost" \
  "ls ~/exile/$safe/dist/exile_*.deb ~/exile/$safe/dist/Exile-*.AppImage 2>/dev/null"); do
  name=$(basename "$remote")
  scp -q "${vopts[@]}" "$vmhost:exile/$safe/dist/$name" "$repo/dist/$name"
  found=1
done
[ -n "$found" ] || {
  echo "package-linux.sh: no dist/*.deb or dist/*.AppImage in ~/exile/$safe/dist on $vmhost" >&2
  exit 70
}
echo "package-linux.sh: done:"
ls -l "$repo"/dist/*.deb "$repo"/dist/*.AppImage
