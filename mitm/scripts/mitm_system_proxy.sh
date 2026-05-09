#!/usr/bin/env bash
set -euo pipefail

COMMAND="${1:-status}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVICE="${AI_GATEWAY_NETWORK_SERVICE:-Wi-Fi}"
MITM_BIND="${MITM_PROXY_BIND:-127.0.0.1:3128}"
MITM_HOST="${MITM_BIND%:*}"
MITM_PORT="${MITM_BIND##*:}"
MITM_BIN="${AI_GATEWAY_MITM_BIN:-$ROOT/target/debug/mitm_proxy}"
STATE_DIR="${AI_GATEWAY_STATE_DIR:-$ROOT/.mitm}"
PID_FILE="$STATE_DIR/mitm_proxy.pid"
LOG_FILE="$STATE_DIR/mitm_proxy.log"
GUARD_PID_FILE="$STATE_DIR/proxy_safety_guard.pid"
GUARD_DELAY_SECONDS="${AI_GATEWAY_PROXY_GUARD_SECONDS:-600}"

proxy_enabled=0

require_macos_networksetup() {
  if ! command -v networksetup >/dev/null 2>&1; then
    echo "networksetup is required for macOS system proxy control" >&2
    exit 1
  fi
}

disable_proxy() {
  require_macos_networksetup
  networksetup -setwebproxystate "$SERVICE" off >/dev/null 2>&1 || true
  networksetup -setsecurewebproxystate "$SERVICE" off >/dev/null 2>&1 || true
  networksetup -setautoproxystate "$SERVICE" off >/dev/null 2>&1 || true
  networksetup -setproxyautodiscovery "$SERVICE" off >/dev/null 2>&1 || true
  proxy_enabled=0
}

enable_proxy() {
  require_macos_networksetup
  networksetup -setwebproxy "$SERVICE" "$MITM_HOST" "$MITM_PORT" >/dev/null
  networksetup -setsecurewebproxy "$SERVICE" "$MITM_HOST" "$MITM_PORT" >/dev/null
  networksetup -setwebproxystate "$SERVICE" on >/dev/null
  networksetup -setsecurewebproxystate "$SERVICE" on >/dev/null
  networksetup -setautoproxystate "$SERVICE" off >/dev/null 2>&1 || true
  networksetup -setproxyautodiscovery "$SERVICE" off >/dev/null 2>&1 || true
  proxy_enabled=1
}

start_guard() {
  mkdir -p "$STATE_DIR"
  if [[ -f "$GUARD_PID_FILE" ]] && kill -0 "$(cat "$GUARD_PID_FILE")" >/dev/null 2>&1; then
    return
  fi
  (
    sleep "$GUARD_DELAY_SECONDS"
    "$0" stop-proxy-only
  ) >"$STATE_DIR/proxy_safety_guard.log" 2>&1 &
  echo "$!" >"$GUARD_PID_FILE"
}

stop_guard() {
  if [[ -f "$GUARD_PID_FILE" ]]; then
    kill "$(cat "$GUARD_PID_FILE")" >/dev/null 2>&1 || true
    rm -f "$GUARD_PID_FILE"
  fi
}

port_is_listening() {
  lsof -nP -iTCP:"$MITM_PORT" -sTCP:LISTEN >/dev/null 2>&1
}

wait_for_port() {
  for _ in $(seq 1 50); do
    if port_is_listening; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

start_mitm() {
  mkdir -p "$STATE_DIR"
  if port_is_listening; then
    return
  fi
  if [[ ! -x "$MITM_BIN" ]]; then
    echo "MITM binary is missing or not executable: $MITM_BIN" >&2
    echo "Run: cargo build --bin mitm_proxy" >&2
    exit 1
  fi
  (
    cd "$ROOT"
    exec nohup env \
      MITM_PROXY_BIND="$MITM_BIND" \
      MITM_CA_COMMON_NAME="${MITM_CA_COMMON_NAME:-AI Gateway Community MITM CA}" \
      MITM_REPLACEMENT_STORE_ENABLED="${MITM_REPLACEMENT_STORE_ENABLED:-true}" \
      MITM_REPLACEMENT_STORE_PATH="${MITM_REPLACEMENT_STORE_PATH:-$STATE_DIR/reversible-map.json}" \
      "$MITM_BIN"
  ) >"$LOG_FILE" 2>&1 &
  echo "$!" >"$PID_FILE"
  if ! wait_for_port; then
    echo "MITM did not start on $MITM_BIND" >&2
    tail -80 "$LOG_FILE" >&2 || true
    exit 1
  fi
}

stop_mitm() {
  if [[ -f "$PID_FILE" ]]; then
    kill "$(cat "$PID_FILE")" >/dev/null 2>&1 || true
    rm -f "$PID_FILE"
  fi
  if port_is_listening; then
    lsof -tiTCP:"$MITM_PORT" -sTCP:LISTEN | xargs -r kill >/dev/null 2>&1 || true
  fi
}

status() {
  echo "service=$SERVICE"
  echo "mitm_bind=$MITM_BIND"
  if port_is_listening; then
    echo "mitm=running"
    lsof -nP -iTCP:"$MITM_PORT" -sTCP:LISTEN || true
  else
    echo "mitm=stopped"
  fi
  scutil --proxy | sed -n '1,80p'
}

on_error() {
  if [[ "$proxy_enabled" == "1" ]]; then
    disable_proxy
  fi
}
trap on_error ERR

case "$COMMAND" in
  start)
    disable_proxy
    start_mitm
    enable_proxy
    start_guard
    status
    ;;
  stop)
    disable_proxy
    stop_guard
    stop_mitm
    status
    ;;
  restart)
    "$0" stop
    "$0" start
    ;;
  status)
    status
    ;;
  stop-proxy-only)
    disable_proxy
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|status}" >&2
    exit 2
    ;;
esac
