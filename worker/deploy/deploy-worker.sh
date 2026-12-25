#!/usr/bin/env bash
# One-command worker deploy on the VM.
#
# The systemd service runs the worker from $RUNDIR, which has its own .venv and
# .env. That is a SEPARATE copy from the git clone at $REPO, so "git pull" alone
# changes nothing. This script pulls, makes a backup, copies the code, restarts
# and checks. When the new version is not healthy it puts the old one back.
#
# Usage:  bash worker/deploy/deploy-worker.sh [--wait | --force]
#   --wait   scans are running: wait until they are done (at most 3 hours)
#   --force  restart now; running scans go back to the queue and start again
#
# Apply the database migrations first. Undo by hand: see "Rollback" in worker/README.md.
set -euo pipefail

REPO="${REPO:-$HOME/cyber-recon}"
BRANCH="${BRANCH:-master}"
RUNDIR="${RUNDIR:-/home/ubuntu/recon-worker}"
SERVICE="${SERVICE:-recon-worker}"
BACKUPS="${BACKUPS:-$HOME/backups/worker}"
URL="${URL:-http://127.0.0.1:8000}"
KEEP=10
# What belongs to this machine and not to the repository.
EXCLUDES=(--exclude /.venv --exclude /.env --exclude /RELEASE --exclude __pycache__)

say() { echo "==> $*"; }
fail() { echo "ERROR: $*" >&2; exit 1; }

# How many scans run now. Prints "?" when the worker does not answer.
running_scans() {
  local secret
  secret="$(sed -n 's/^WORKER_SECRET=//p' "$RUNDIR/.env" | tr -d '\r' | tail -n 1)"
  # The header goes in through stdin, so the secret is never visible in the process list.
  printf 'X-Worker-Secret: %s\n' "$secret" | curl -sf -m 10 -H @- "$URL/queue" 2>/dev/null | python3 -c '
import json, sys
q = json.load(sys.stdin)
print(len(q["running"]) if "running" in q else int(bool(q.get("current"))))' 2>/dev/null || echo "?"
}

wait_for_scans() {
  local mode="$1" running deadline=$((SECONDS + 3 * 3600))
  while true; do
    running="$(running_scans)"
    case "$running" in
      0) return ;;
      "?")
        # Only a stopped service is sure to run nothing. A wrong secret or a busy worker looks the same from here.
        if ! systemctl is-active --quiet "$SERVICE"; then say "The worker is stopped, so there is nothing to wait for."; return; fi
        [ "$mode" = force ] && { say "The worker does not say what it runs. Going on because of --force."; return; }
        [ "$mode" = wait ] || fail "the worker does not say whether scans are running. Check it, or use --force."
        ;;
    esac
    [ "$mode" = force ] && { say "$running scan(s) go back to the queue."; return; }
    [ "$mode" = wait ] || fail "$running scan(s) are running. Use --wait to wait for them or --force to restart them."
    [ "$SECONDS" -lt "$deadline" ] || fail "still $running scan(s) after 3 hours. Nothing was changed."
    say "$running scan(s) running, waiting..."
    sleep 30
  done
}

# healthy [version]: up, connected to the database and, if given, that version.
healthy() {
  local want="${1:-}" i
  for i in $(seq 1 45); do
    sleep 1
    if curl -sf -m 5 "$URL/health" 2>/dev/null | python3 -c '
import json, sys
h, want = json.load(sys.stdin), sys.argv[1]
sys.exit(0 if h.get("ok") and (not want or (h.get("version") == want and h.get("db_ok") and h.get("polling"))) else 1)' "$want" 2>/dev/null; then
      echo "OK: $(curl -s -m 5 "$URL/health")"
      return 0
    fi
  done
  return 1
}

install_packages() {
  "$RUNDIR/.venv/bin/pip" install --quiet --disable-pip-version-check -r "$RUNDIR/requirements.txt"
}

# Copy a system file when it changed, and keep the old one next to the backup.
install_file() {
  local from="$1" to="$2"
  [ -f "$from" ] || return 1
  sudo cmp -s "$from" "$to" && return 1
  if sudo test -f "$to"; then
    mkdir -p "$SAVED$(dirname "$to")"
    sudo cp "$to" "$SAVED$to"
  else
    NEW_FILES+=("$to")
  fi
  sudo install -D -m 644 "$from" "$to"
  say "Installed $to"
}

install_units() {
  local units=/etc/systemd/system changed=no name
  install_file "$RUNDIR/deploy/recon-worker.service" "$units/$SERVICE.service" && changed=yes
  install_file "$RUNDIR/deploy/recon-worker.service.d/limits.conf" "$units/$SERVICE.service.d/limits.conf" && changed=yes
  for name in cve-sync.service cve-sync.timer; do
    install_file "$RUNDIR/deploy/$name" "$units/$name" && changed=yes
  done
  [ "$changed" = no ] || sudo systemctl daemon-reload
}

# Caddy is not touched by a rollback: a file that passed its check is loaded without downtime.
install_caddy() {
  local file=/etc/caddy/Caddyfile
  if ! command -v caddy >/dev/null || sudo cmp -s "$RUNDIR/deploy/Caddyfile" "$file"; then return 0; fi
  if ! caddy adapt --adapter caddyfile --config "$RUNDIR/deploy/Caddyfile" >/dev/null 2>&1; then
    echo "WARN: the new Caddyfile did not pass its check; the old one stays."
    return 0
  fi
  install_file "$RUNDIR/deploy/Caddyfile" "$file" || return 0
  sudo systemctl reload caddy || echo "WARN: Caddy did not reload. Check: journalctl -u caddy -n 20"
}

rollback() {
  local file old
  echo "ERROR: $1. Putting the old version back." >&2
  old="$(mktemp -d)"
  tar -xzf "$BACKUP" -C "$old"
  rsync -a --delete "${EXCLUDES[@]}" "$old/" "$RUNDIR/"
  if [ -f "$old/RELEASE" ]; then cp "$old/RELEASE" "$RUNDIR/RELEASE"; else rm -f "$RUNDIR/RELEASE"; fi
  rm -rf "$old"
  [ "$PACKAGES" = no ] || install_packages || echo "WARN: the old packages could not be installed"
  for file in "${NEW_FILES[@]}"; do sudo rm -f "$file"; done
  if [ -d "$SAVED/etc/systemd" ]; then sudo cp -r "$SAVED/etc/systemd/." /etc/systemd/; fi
  sudo systemctl daemon-reload
  sudo systemctl restart "$SERVICE" || true
  healthy || echo "ERROR: the old version is not healthy either." >&2
  echo "Logs:  journalctl -u $SERVICE -n 50 --no-pager" >&2
  exit 1
}

# In a function, so bash has read the whole file before "git pull" replaces it.
main() {
  local mode=ask sha before
  case "${1:-}" in
    "") ;;
    --wait) mode=wait ;;
    --force) mode=force ;;
    *) fail "unknown option $1 (use --wait or --force)" ;;
  esac
  [ -d "$RUNDIR/.venv" ] || fail "$RUNDIR has no .venv. Do the first setup in worker/README.md."

  say "Getting $BRANCH in $REPO"
  # --ff-only: never merge unexpected history during a deploy.
  git -C "$REPO" pull --ff-only origin "$BRANCH"
  sha="$(git -C "$REPO" rev-parse --short=12 HEAD)"

  wait_for_scans "$mode"

  umask 077
  mkdir -p "$BACKUPS"
  BACKUP="$BACKUPS/worker-$(date -u +%Y%m%d-%H%M%S)-$sha.tgz"
  SAVED="${BACKUP%.tgz}.system"
  NEW_FILES=()
  PACKAGES=no
  say "Backup: $BACKUP"
  tar -czf "$BACKUP" -C "$RUNDIR" --exclude=./.venv --exclude=./.env --exclude=__pycache__ .
  # shellcheck disable=SC2012  # our own file names, no spaces
  ls -1t "$BACKUPS"/worker-*.tgz | tail -n "+$((KEEP + 1))" | while read -r old; do rm -rf "$old" "${old%.tgz}.system"; done

  say "Copying the code into $RUNDIR"
  before="$(sha256sum <"$RUNDIR/requirements.txt" 2>/dev/null || true)"
  # --delete: a removed file must not stay behind and be imported.
  umask 022
  rsync -a --delete "${EXCLUDES[@]}" "$REPO/worker/" "$RUNDIR/" || rollback "the code could not be copied"
  if [ "$before" != "$(sha256sum <"$RUNDIR/requirements.txt")" ]; then
    say "Installing Python packages"
    PACKAGES=yes
    install_packages || rollback "the packages could not be installed"
  fi
  "$RUNDIR/.venv/bin/python" -m compileall -q "$RUNDIR/app" || rollback "the code does not compile"
  echo "$sha $(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$RUNDIR/RELEASE" || rollback "the release file could not be written"
  install_units || rollback "the service files could not be installed"

  say "Restarting $SERVICE"
  sudo systemctl restart "$SERVICE" || rollback "the service did not start"
  healthy "$sha" || rollback "the new version is not healthy after 45 seconds"
  install_caddy
  say "Done: $sha"
}

main "$@"
