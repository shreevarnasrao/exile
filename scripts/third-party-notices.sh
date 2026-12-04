#!/usr/bin/env bash
# third-party-notices.sh: write packaging/THIRD-PARTY-NOTICES.html, the licenses of every
# library that the Exile programs include (Linux and Windows).
#
#   scripts/third-party-notices.sh          write the file
#   scripts/third-party-notices.sh --check  exit 1 when the committed file is out of date
#
# Needs cargo-about. The script installs it with cargo when it is missing.
# Settings: about.toml (the accepted licenses) and about.hbs (the page).
# Run it after each change to Cargo.lock, and commit the result.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
out=packaging/THIRD-PARTY-NOTICES.html
command -v cargo-about >/dev/null 2>&1 || cargo install --locked --features cli cargo-about
if [ "${1-}" = "--check" ]; then
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  cargo about generate --locked --fail -o "$tmp" about.hbs
  if ! cmp -s "$tmp" "$out"; then
    echo "third-party-notices: $out is out of date; run scripts/third-party-notices.sh" >&2
    exit 1
  fi
  echo "third-party-notices: $out is up to date"
  exit 0
fi
cargo about generate --locked --fail -o "$out" about.hbs
echo "third-party-notices: wrote $out"
