#!/usr/bin/env bash
set -euo pipefail

COMMAND="${1:-status}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${AI_GATEWAY_STATE_DIR:-$ROOT/.mitm}"
DOMAINS="${MITM_TRANSPARENT_DOMAINS:-claude.ai api.anthropic.com a-api.anthropic.com anthropic.com}"
CLIENTS="${MITM_TRANSPARENT_CLIENTS:-any}"
INTERFACE="${MITM_TRANSPARENT_INTERFACE:-$(route get default 2>/dev/null | awk '/interface:/{print $2; exit}')}"
TRANSPARENT_BIND="${MITM_TRANSPARENT_BIND:-127.0.0.1:3130}"
TRANSPARENT_HOST="${TRANSPARENT_BIND%:*}"
TRANSPARENT_PORT="${TRANSPARENT_BIND##*:}"
ANCHOR_NAME="${MITM_TRANSPARENT_PF_ANCHOR:-ai-gateway}"
ANCHOR_FILE="/etc/pf.anchors/${ANCHOR_NAME}"
PF_CONF="/etc/pf.conf"
BACKUP_FILE="$STATE_DIR/pf.conf.ai-gateway.backup"
RULE_FILE="$STATE_DIR/pf.${ANCHOR_NAME}.rules"

require_macos() {
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "transparent pf mode is currently macOS-only" >&2
    exit 1
  fi
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "This command needs root. Run with sudo: sudo $0 $COMMAND" >&2
    exit 1
  fi
}

check_transparent_listener() {
  if ! nc -z "$TRANSPARENT_HOST" "$TRANSPARENT_PORT" >/dev/null 2>&1; then
    cat >&2 <<EOF
Transparent listener is not reachable at ${TRANSPARENT_BIND}.
Start MITM first, for example:

  MITM_TRANSPARENT_ENABLED=true MITM_TRANSPARENT_BIND=${TRANSPARENT_BIND} cargo run --bin mitm_proxy

Refusing to install pf redirect rules without a healthy listener.
EOF
    exit 1
  fi
}

acknowledge_local_loop_risk() {
  if [[ "${MITM_TRANSPARENT_ACK_LOCAL_LOOP_RISK:-}" == "1" ]]; then
    return
  fi

  cat >&2 <<EOF
Refusing to start transparent pf capture without explicit acknowledgement.

Why: macOS pf rdr rules are packet-level and cannot exclude the MITM process by
process name. If this host also makes the upstream connection to the same
provider IPs, MITM can redirect its own outbound traffic back into itself.

Safe modes:
  - explicit proxy / app env for same-host developer tools;
  - pf on a gateway/VM where client source IPs are different from the MITM host;
  - future Network Extension/TUN agent for true same-host per-app capture.

For a short local lab test only, re-run with:

  MITM_TRANSPARENT_ACK_LOCAL_LOOP_RISK=1 sudo -E $0 start

If you use gateway mode, set MITM_TRANSPARENT_CLIENTS to the client subnet/IPs
so MITM's own upstream traffic is not in scope.
EOF
  exit 1
}

ensure_state_dir() {
  mkdir -p "$STATE_DIR"
}

resolve_ipv4s() {
  local domain ip
  for domain in $DOMAINS; do
    if command -v dig >/dev/null 2>&1; then
      dig +short A "$domain" | awk '/^[0-9.]+$/ {print}'
    else
      dscacheutil -q host -a name "$domain" 2>/dev/null | awk '/ip_address:/ {print $2}' | awk '/^[0-9.]+$/ {print}'
    fi
  done | sort -u
}

write_anchor_rules() {
  ensure_state_dir
  local ips
  ips="$(resolve_ipv4s || true)"
  if [[ -z "$ips" ]]; then
    echo "Could not resolve any IPv4 targets for: $DOMAINS" >&2
    exit 1
  fi

  {
    echo "# AI Gateway transparent MITM anchor"
    echo "# generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    echo "# domains: $DOMAINS"
    echo "table <ai_gateway_targets> persist {"
    echo "$ips" | sed 's/^/  /'
    echo "}"
    if [[ "$CLIENTS" != "any" ]]; then
      echo
      echo "table <ai_gateway_clients> persist {"
      printf "%s\n" $CLIENTS | sed 's/^/  /'
      echo "}"
    fi
    echo
    if [[ "$CLIENTS" == "any" ]]; then
      echo "rdr pass on ${INTERFACE} inet proto tcp from any to <ai_gateway_targets> port 443 -> ${TRANSPARENT_HOST} port ${TRANSPARENT_PORT}"
    else
      echo "rdr pass on ${INTERFACE} inet proto tcp from <ai_gateway_clients> to <ai_gateway_targets> port 443 -> ${TRANSPARENT_HOST} port ${TRANSPARENT_PORT}"
    fi
  } >"$RULE_FILE"

  pfctl -nf "$RULE_FILE"
  install -m 0600 "$RULE_FILE" "$ANCHOR_FILE"
}

ensure_pf_conf_anchor() {
  ensure_state_dir
  if ! grep -q "AI Gateway transparent MITM begin" "$PF_CONF"; then
    cp "$PF_CONF" "$BACKUP_FILE"
    cat >>"$PF_CONF" <<EOF

# AI Gateway transparent MITM begin
rdr-anchor "${ANCHOR_NAME}"
anchor "${ANCHOR_NAME}"
load anchor "${ANCHOR_NAME}" from "${ANCHOR_FILE}"
# AI Gateway transparent MITM end
EOF
  fi
}

remove_pf_conf_anchor() {
  if [[ -f "$PF_CONF" ]] && grep -q "AI Gateway transparent MITM begin" "$PF_CONF"; then
    awk '
      /# AI Gateway transparent MITM begin/ {skip=1; next}
      /# AI Gateway transparent MITM end/ {skip=0; next}
      skip != 1 {print}
    ' "$PF_CONF" >"$PF_CONF.tmp.ai-gateway"
    cat "$PF_CONF.tmp.ai-gateway" >"$PF_CONF"
    rm -f "$PF_CONF.tmp.ai-gateway"
  fi
}

start_pf() {
  require_macos
  require_root
  if [[ -z "$INTERFACE" ]]; then
    echo "Could not determine default network interface. Set MITM_TRANSPARENT_INTERFACE." >&2
    exit 1
  fi
  check_transparent_listener
  acknowledge_local_loop_risk

  if ! write_anchor_rules || ! ensure_pf_conf_anchor || ! pfctl -f "$PF_CONF"; then
    echo "pf start failed; rolling back AI Gateway anchor." >&2
    : >"$ANCHOR_FILE" 2>/dev/null || true
    pfctl -a "$ANCHOR_NAME" -F all >/dev/null 2>&1 || true
    pfctl -f "$PF_CONF" >/dev/null 2>&1 || true
    exit 1
  fi

  pfctl -E >/dev/null 2>&1 || true
  status
}

stop_pf() {
  require_macos
  require_root
  : >"$ANCHOR_FILE"
  pfctl -a "$ANCHOR_NAME" -F all >/dev/null 2>&1 || true
  pfctl -f "$PF_CONF" >/dev/null
  status
}

uninstall_pf() {
  require_macos
  require_root
  stop_pf >/dev/null || true
  remove_pf_conf_anchor
  rm -f "$ANCHOR_FILE" "$RULE_FILE"
  pfctl -f "$PF_CONF" >/dev/null
  status
}

status() {
  require_macos
  echo "anchor=$ANCHOR_NAME"
  echo "interface=${INTERFACE:-unknown}"
  echo "transparent_bind=$TRANSPARENT_BIND"
  echo "domains=$DOMAINS"
  echo "clients=$CLIENTS"
  echo "anchor_file=$ANCHOR_FILE"
  echo
  echo "--- transparent listener ---"
  if nc -z "$TRANSPARENT_HOST" "$TRANSPARENT_PORT" >/dev/null 2>&1; then
    echo "ok: ${TRANSPARENT_BIND} is reachable"
  else
    echo "down: ${TRANSPARENT_BIND} is not reachable"
  fi
  echo
  if [[ -f "$ANCHOR_FILE" ]]; then
    echo "--- anchor file ---"
    sed -n '1,120p' "$ANCHOR_FILE"
  else
    echo "anchor file missing"
  fi
  echo
  echo "--- pf status ---"
  pfctl -s info 2>/dev/null | sed -n '1,20p' || true
}

case "$COMMAND" in
  start)
    start_pf
    ;;
  refresh)
    start_pf
    ;;
  stop)
    stop_pf
    ;;
  uninstall)
    uninstall_pf
    ;;
  status)
    status
    ;;
  *)
    echo "Usage: $0 {start|refresh|stop|uninstall|status}" >&2
    exit 2
    ;;
esac
