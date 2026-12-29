#!/usr/bin/env bash
# Installs the extra scan tools for an ARM64 Ubuntu server:
#   katana (site crawler), jsluice (reads JavaScript), ffuf (API paths),
#   gowitness (screenshots), waymore (archived URLs), wpscan (WordPress),
#   wapiti (web-app scanner), graphql-cop (GraphQL security)
#
# Every download has a fixed version and checksum. Run it again after changing a
# version below; it replaces only its own files. The worker finds them by itself.
#
# Usage:  bash worker/deploy/install-tools.sh
set -euo pipefail

TOOLS="${TOOLS:-$HOME/tools}"
BIN="$TOOLS/bin"
KATANA=1.9.0 FFUF=2.3.0 GOWITNESS=3.2.2 GO=1.26.12
JSLUICE=v0.0.0-20240110145140-0ddfab153e06
WAYMORE=9.1

case "$(uname -m)" in
  aarch64 | arm64) ARCH=arm64 ;;
  *) echo "ERROR: only checksums for ARM64 are in this script. Add the ones for $(uname -m) from the release pages." >&2; exit 1 ;;
esac
SUM_KATANA=363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db
SUM_FFUF=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8
SUM_GOWITNESS=207f4abd2e6129f601346e44a3768e0549dd39a4498ee8602b1774b1a100c477
SUM_GO=f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428

say() { echo "==> $*"; }
WORK="$(mktemp -d /tmp/recon-tools.XXXXXX)"
# Go marks its module cache read-only, so it is made writable before it goes.
trap 'chmod -R u+w "$WORK" && rm -r "$WORK"' EXIT

fetch() { # url file sha256
  curl -fsSL --retry 3 -o "$WORK/$2" "$1"
  echo "$3  $WORK/$2" | sha256sum -c --quiet
}

mkdir -p "$BIN"
GH=https://github.com

say "katana $KATANA"
fetch "$GH/projectdiscovery/katana/releases/download/v$KATANA/katana_${KATANA}_linux_$ARCH.zip" katana.zip "$SUM_KATANA"
unzip -qo "$WORK/katana.zip" katana -d "$WORK"
install -m 755 "$WORK/katana" "$BIN/katana"

say "ffuf $FFUF"
fetch "$GH/ffuf/ffuf/releases/download/v$FFUF/ffuf_${FFUF}_linux_$ARCH.tar.gz" ffuf.tgz "$SUM_FFUF"
tar -xzf "$WORK/ffuf.tgz" -C "$WORK" ffuf
install -m 755 "$WORK/ffuf" "$BIN/ffuf"

say "gowitness $GOWITNESS"
fetch "$GH/sensepost/gowitness/releases/download/$GOWITNESS/gowitness-$GOWITNESS-linux-$ARCH" gowitness "$SUM_GOWITNESS"
install -m 755 "$WORK/gowitness" "$BIN/gowitness"

# jsluice has no ready-made builds. Go checks the source against its public checksum list.
say "jsluice $JSLUICE (built from source, takes a few minutes)"
if ! command -v gcc >/dev/null; then sudo apt-get install -y -qq --no-install-recommends gcc libc6-dev >/dev/null; fi
fetch "https://go.dev/dl/go$GO.linux-$ARCH.tar.gz" go.tgz "$SUM_GO"
tar -xzf "$WORK/go.tgz" -C "$WORK"
GOPATH="$WORK/gopath" GOCACHE="$WORK/cache" GOBIN="$WORK/out" GOTOOLCHAIN=local GOFLAGS=-p=2 CGO_ENABLED=1 \
  nice -n 15 "$WORK/go/bin/go" install "github.com/BishopFox/jsluice/cmd/jsluice@$JSLUICE"
install -m 755 "$WORK/out/jsluice" "$BIN/jsluice"

say "waymore $WAYMORE"
[ -x "$TOOLS/waymore/bin/pip" ] || python3 -m venv "$TOOLS/waymore"
"$TOOLS/waymore/bin/pip" install --quiet --disable-pip-version-check "waymore==$WAYMORE"
ln -sf "$TOOLS/waymore/bin/waymore" "$BIN/waymore"

# wpscan (Ruby gem): the WordPress scanner. Only runs where WordPress is detected.
say "wpscan + its metadata database"
if ! command -v wpscan >/dev/null; then
  sudo apt-get install -y -qq ruby-dev build-essential libcurl4-openssl-dev >/dev/null
  sudo gem install wpscan --no-document
fi
# wpscan refuses to scan without a local metadata DB; warm it once as the service
# user. With --no-update dropped in the runner, it refreshes itself when stale.
HOME="${HOME:-/home/ubuntu}" wpscan --update --no-banner >/dev/null 2>&1 || true

# wapiti (pipx): the active web-app scanner (XSS/SQLi/RCE/LFI...). Opt-in per scan.
say "wapiti (web-app scanner)"
if ! command -v pipx >/dev/null; then sudo apt-get install -y -qq pipx >/dev/null; fi
export PATH="$HOME/.local/bin:$PATH"
pipx install wapiti3 >/dev/null 2>&1 || pipx upgrade wapiti3 >/dev/null 2>&1 || true

# graphql-cop (git + its own venv): GraphQL abuse checks. Fires only on an API stack.
# Not on PyPI, so it is cloned and wrapped as a single binary at $BIN/graphql-cop.
say "graphql-cop (GraphQL security)"
GQC="$TOOLS/graphql-cop"
if [ ! -d "$GQC" ]; then git clone --depth 1 https://github.com/dolevf/graphql-cop "$GQC" >/dev/null 2>&1; fi
python3 -m venv "$GQC/.venv" 2>/dev/null || true
"$GQC/.venv/bin/pip" install -q -r "$GQC/requirements.txt" >/dev/null 2>&1 || "$GQC/.venv/bin/pip" install -q requests simplejson >/dev/null 2>&1 || true
cat > "$BIN/graphql-cop" <<WRAP
#!/bin/sh
exec "$GQC/.venv/bin/python" "$GQC/graphql-cop.py" "\$@"
WRAP
chmod +x "$BIN/graphql-cop"

# Not every program can tell its version, so the server page reads them here.
printf '%s\n' "katana $KATANA" "ffuf $FFUF" "gowitness $GOWITNESS" "jsluice $JSLUICE" "waymore $WAYMORE" >"$BIN/VERSIONS"

say "Installed in $BIN:"
ls -l "$BIN"
