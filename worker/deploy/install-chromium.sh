#!/usr/bin/env bash
# Installs (or updates) the browser that takes the screenshots. Safe to run again.
#
#   bash worker/deploy/install-chromium.sh
#
# Google's own Chrome package, for arm64 and amd64: signed, and updated together with
# Ubuntu's packages. Ubuntu's chromium-browser is only a shell around a snap, and snaps
# do not run inside the worker's service.
#
# Chrome's sandbox stays on. Ubuntu 24.04 blocks the user namespaces it needs, except
# for programs with an AppArmor profile that allows them. Ubuntu ships one for
# /opt/google/chrome/chrome, and the Chrome package adds its own where that is missing.
set -euo pipefail

BROWSER=/opt/google/chrome/chrome
KEYRING=/usr/share/keyrings/google-chrome.gpg
# Google Inc. (Linux Packages Signing Authority), https://www.google.com/linuxrepositories/
FINGERPRINT=EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796

fail() { echo "ERROR: $*" >&2; exit 1; }

arch="$(dpkg --print-architecture)"
case "$arch" in arm64 | amd64) ;; *) fail "there is no Chrome package for $arch" ;; esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if [ ! -s "$KEYRING" ]; then
  curl -fsS -m 30 -o "$tmp/key.pub" https://dl.google.com/linux/linux_signing_key.pub
  mkdir -m 700 "$tmp/gnupg"
  gpg --homedir "$tmp/gnupg" --quiet --import "$tmp/key.pub" 2>/dev/null
  # Only the key with this fingerprint, whatever else the file holds.
  gpg --homedir "$tmp/gnupg" --export "$FINGERPRINT" >"$tmp/google-chrome.gpg"
  [ -s "$tmp/google-chrome.gpg" ] || fail "Google's signing key has another fingerprint than expected"
  sudo install -m 644 "$tmp/google-chrome.gpg" "$KEYRING"
fi

# The package keeps this file and the key up to date from here on.
if [ ! -f /etc/apt/sources.list.d/google-chrome.sources ]; then
  sudo tee /etc/apt/sources.list.d/google-chrome.sources >/dev/null <<SOURCES
Types: deb
URIs: https://dl.google.com/linux/chrome-stable/deb/
Suites: stable
Components: main
Architectures: $arch
Signed-By: $KEYRING
SOURCES
fi

# A browser that opens strange pages needs its security updates, every day.
echo 'Unattended-Upgrade::Origins-Pattern { "origin=Google LLC,site=dl.google.com"; };' |
  sudo tee /etc/apt/apt.conf.d/52google-chrome-updates >/dev/null

sudo apt-get update -q
sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -yq --no-install-recommends google-chrome-stable fonts-noto-core fonts-noto-cjk fonts-noto-color-emoji

[ -x "$BROWSER" ] || fail "$BROWSER is missing after the installation"

# Start it once the way the worker does: with its sandbox.
timeout -k 5 60 "$BROWSER" --headless --disable-gpu --disable-breakpad --user-data-dir="$tmp/profile" --dump-dom \
  'data:text/html,<p>it works</p>' >"$tmp/dom" 2>"$tmp/log" || { tail -n 5 "$tmp/log" >&2; fail "the browser does not start. Is its AppArmor profile loaded? sudo aa-status | grep chrome"; }
grep -q 'it works' "$tmp/dom" || fail "the browser started but did not show a page"

echo "OK: $("$BROWSER" --version)"
echo "Set in the worker's .env: ENABLE_SCREENSHOTS=true and CHROMIUM_BIN=$BROWSER"
