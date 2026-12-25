#!/usr/bin/env bash
# Installs or updates the AI Privacy Shield gateway on the Linux server that runs zhizhu.
#   sudo bash deploy/install-server.sh             install or update, leave zhizhu as it is
#   sudo bash deploy/install-server.sh --connect   also point zhizhu at it and restart zhizhu
#   sudo bash deploy/install-server.sh --disconnect   zhizhu talks to the model service directly again
#   ... --new-key   only when the key for the ledger is lost for good: the old ledger is set aside, unreadable
# The gateway listens on 127.0.0.1 only. Nothing is sent by this script.
set -euo pipefail
umask 022
[ "$(id -u)" = 0 ] || { echo "Please run with sudo."; exit 1; }
HERE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT=/opt/ai-privacy-shield; STATE=/var/lib/ai-privacy-shield; ETC=/etc/ai-privacy-shield
ZENV="${ZHIZHU_ENV:-/etc/zhizhu/zhizhu.env}"; ZSERVICE="${ZHIZHU_SERVICE:-zhizhu}"
MODE=""; NEWKEY=""
for arg in "$@"; do
  case "$arg" in
    --connect|--disconnect) [ -z "$MODE" ] || { echo "One of --connect and --disconnect only."; exit 1; }; MODE="$arg";;
    --new-key) NEWKEY=1;;
    *) echo "Unknown option: $arg"; exit 1;;
  esac
done

local_key() {  # written by the gateway's own account, so it is checked before root uses it
  local file="$STATE/local-key.txt" key
  if [ -L "$file" ] || [ ! -f "$file" ]; then echo "The local key is not a plain file: $file" >&2; return 1; fi
  key="$(head -c 300 "$file")"
  if ! [[ "$key" =~ ^[A-Za-z0-9_-]{32,200}$ ]]; then echo "The local key does not look right: $file" >&2; return 1; fi
  printf '%s' "$key"
}

zhizhu_lines() {  # rewrites the two lines in zhizhu's settings, keeping owner and mode
  local backup part key="" status=0 old kept
  if [ "$1" = on ]; then key="$(local_key)" || return 1; fi
  backup="$ZENV.before-shield-$(date +%Y%m%d-%H%M%S)"
  cp -a "$ZENV" "$backup"
  part="$(mktemp "$ZENV.XXXXXX")"
  chown --reference="$ZENV" "$part"; chmod --reference="$ZENV" "$part"
  grep -v '^ZHIZHU_SHIELD_\(URL\|KEY\)=' "$ZENV" > "$part" || status=$?
  old="$(grep -c '' "$ZENV" || true)"; kept="$(grep -c '' "$part" || true)"
  local ours; ours="$(grep -c '^ZHIZHU_SHIELD_\(URL\|KEY\)=' "$ZENV" || true)"
  # grep: 0 lines kept, 1 none left, above that an error (a full disk, for example).
  if [ "$status" -gt 1 ] || [ "$((kept + ours))" -ne "$old" ]; then
    rm -f "$part"; echo "zhizhu's settings could not be written; nothing was changed." >&2; return 1
  fi
  if [ "$1" = on ]; then
    # A last line without a line end would swallow the first of ours.
    if [ -s "$part" ] && [ -n "$(tail -c 1 "$part")" ]; then echo >> "$part"; fi
    printf 'ZHIZHU_SHIELD_URL=http://127.0.0.1:%s\nZHIZHU_SHIELD_KEY=%s\n' "$SHIELD_PORT" "$key" >> "$part"
    grep -qx "ZHIZHU_SHIELD_KEY=$key" "$part" || { rm -f "$part"; echo "zhizhu's settings could not be written; nothing was changed." >&2; return 1; }
  fi
  sync "$part"
  mv "$part" "$ZENV"
  if ! systemctl restart "$ZSERVICE" || ! { sleep "${ZHIZHU_WAIT:-8}"; systemctl is-active --quiet "$ZSERVICE"; }; then
    cp -a "$backup" "$ZENV"
    systemctl restart "$ZSERVICE" || true
    echo "zhizhu did not start with the changed settings; the settings from before are back ($backup)." >&2
    return 1
  fi
}

if [ "$MODE" = --disconnect ]; then
  zhizhu_lines off
  echo "zhizhu no longer uses the gateway. The gateway itself keeps running: systemctl disable --now ai-privacy-shield"
  exit 0
fi
if [ "$MODE" = --connect ] && [ ! -f "$ZENV" ]; then echo "zhizhu's settings were not found: $ZENV"; exit 1; fi

PY="$(command -v python3.13 || command -v python3.12 || true)"
[ -n "$PY" ] || { echo "Python 3.12 or 3.13 is needed: apt install python3.12 python3.12-venv"; exit 1; }
id aishield >/dev/null 2>&1 || useradd --system --home-dir "$STATE" --shell /usr/sbin/nologin aishield
install -d -m 0755 "$ROOT" "$ROOT/releases"
install -d -m 0700 -o aishield -g aishield "$STATE"
install -d -m 0700 "$ETC"
if [ ! -s "$ETC/seal-key" ]; then
  if [ -n "$(find "$STATE/ledger" -type f 2>/dev/null | head -n 1)" ]; then
    # A ledger without its key: a new key would not open it, and nobody would notice until it is needed.
    if [ -z "$NEWKEY" ]; then
      echo "There is a ledger in $STATE/ledger, but its key $ETC/seal-key is missing."
      echo "Put the key back from your copy and run this again. If the key is lost for good, run again with --new-key:"
      echo "the old ledger is then set aside (it stays unreadable) and a new one is begun."
      exit 1
    fi
    mv "$STATE/ledger" "$STATE/ledger-without-key-$(date +%Y%m%d-%H%M%S)"
  fi
  # An empty file is left over from an installation that was cut off; a key is never replaced.
  ( umask 077; "$PY" -c 'import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())' > "$ETC/seal-key.new" )
  [ "$(wc -c < "$ETC/seal-key.new")" -eq 45 ] || { echo "The key for the ledger could not be written."; exit 1; }
  sync "$ETC/seal-key.new"; mv "$ETC/seal-key.new" "$ETC/seal-key"
  echo "A new key for the ledger was made: $ETC/seal-key. Keep a copy somewhere else; without it the ledger cannot be read."
fi
[ -f "$ETC/shield.env" ] || ( umask 077; printf 'SHIELD_UPSTREAM=https://api.deepseek.com\nSHIELD_PORT=8790\n' > "$ETC/shield.env" )
# shellcheck disable=SC1091
. "$ETC/shield.env"

# Each release has its own Python environment and service file, so going back is complete.
NEW="$ROOT/releases/$(date +%Y%m%d-%H%M%S)"
install -d -m 0755 "$NEW"
"$PY" -m venv "$NEW/venv"
"$NEW/venv/bin/pip" install --quiet --disable-pip-version-check -r "$HERE/deploy/requirements-server.txt"
cp -r "$HERE/shield" "$NEW/shield"
rm -rf "$NEW/shield/__pycache__"
install -m 0644 "$HERE/deploy/ai-privacy-shield.service" "$NEW/ai-privacy-shield.service"
chown -R root:root "$NEW"; chmod -R u=rwX,go=rX "$NEW"
( cd "$NEW" && PYTHONDONTWRITEBYTECODE=1 ./venv/bin/python -c 'import shield.zhizhu_gateway' ) || { echo "The new version does not load; nothing was changed."; rm -rf "$NEW"; exit 1; }
OLD="$(readlink "$ROOT/current" 2>/dev/null || true)"

use() {  # makes one release the running one
  ln -sfn "$1" "$ROOT/current" &&
    install -m 0644 "$1/ai-privacy-shield.service" /etc/systemd/system/ai-privacy-shield.service &&
    systemctl daemon-reload &&
    systemctl enable --quiet ai-privacy-shield &&
    systemctl restart ai-privacy-shield
}
healthy() {  # our service answers, not some other program on that port
  for _ in $(seq 1 30); do
    if curl -fsS --noproxy '*' "http://127.0.0.1:$SHIELD_PORT/health/live" 2>/dev/null | grep -q '"zhizhu-shield"'; then
      sleep 1; systemctl is-active --quiet ai-privacy-shield && return 0
    fi
    sleep 1
  done
  return 1
}
if ! use "$NEW" || ! healthy; then
  echo "The new version did not start:"; journalctl -u ai-privacy-shield -n 20 --no-pager || true
  if [ -n "$OLD" ] && [ -d "$OLD" ]; then
    use "$OLD" || true
    if healthy; then echo "Went back to the version before."; else echo "The version before does not answer either."; fi
  fi
  exit 1
fi
ls -1dt "$ROOT"/releases/*/ | tail -n +6 | xargs -r rm -rf
echo "The gateway runs: http://127.0.0.1:$SHIELD_PORT (model service: $SHIELD_UPSTREAM)"
if [ "$MODE" = --connect ]; then zhizhu_lines on; echo "zhizhu now sends cloud model requests through it."; fi
