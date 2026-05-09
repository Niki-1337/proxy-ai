#!/usr/bin/env bash
set -euo pipefail

COMMAND="${1:-status}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${AI_GATEWAY_STATE_DIR:-$ROOT/.mitm}"
CERT_FILE="${MITM_CA_CERT_FILE:-$STATE_DIR/ai-gateway-mitm-ca.pem}"
KEYCHAIN="${AI_GATEWAY_KEYCHAIN:-$HOME/Library/Keychains/login.keychain-db}"

CURRENT_CN="${MITM_CA_COMMON_NAME:-AI Gateway Community MITM CA}"
LEGACY_CNS=(
  "AI Sanitization Gateway MITM CA"
  "AI Gateway MITM CA"
)

require_macos_security() {
  if ! command -v security >/dev/null 2>&1; then
    echo "security is required for macOS keychain certificate management" >&2
    exit 1
  fi
}

require_cert() {
  if [[ ! -f "$CERT_FILE" ]]; then
    echo "MITM CA certificate not found: $CERT_FILE" >&2
    echo "Start mitm_proxy once or run scripts/mitm_system_proxy.sh start to generate it." >&2
    exit 1
  fi
}

fingerprint() {
  openssl x509 -in "$CERT_FILE" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':'
}

delete_by_common_name() {
  local cn="$1"
  local hashes
  hashes="$(security find-certificate -a -c "$cn" -Z "$KEYCHAIN" 2>/dev/null \
    | awk '/SHA-256 hash:/ {print $3}' || true)"
  if [[ -z "$hashes" ]]; then
    return
  fi
  while IFS= read -r hash; do
    [[ -z "$hash" ]] && continue
    security delete-certificate -Z "$hash" "$KEYCHAIN" >/dev/null 2>&1 || true
  done <<< "$hashes"
}

install_cert() {
  require_macos_security
  require_cert
  security add-trusted-cert \
    -d \
    -r trustRoot \
    -p ssl \
    -k "$KEYCHAIN" \
    "$CERT_FILE"
}

status() {
  require_macos_security
  echo "cert_file=$CERT_FILE"
  if [[ -f "$CERT_FILE" ]]; then
    openssl x509 -in "$CERT_FILE" -noout -subject -issuer -fingerprint -sha256 -serial
  else
    echo "cert=missing"
  fi
  echo
  echo "keychain_matches:"
  security find-certificate -a -c "$CURRENT_CN" -Z "$KEYCHAIN" 2>/dev/null || true
  for cn in "${LEGACY_CNS[@]}"; do
    security find-certificate -a -c "$cn" -Z "$KEYCHAIN" 2>/dev/null || true
  done
}

case "$COMMAND" in
  install)
    install_cert
    echo "installed trusted MITM CA into $KEYCHAIN"
    fingerprint
    ;;
  uninstall)
    require_macos_security
    delete_by_common_name "$CURRENT_CN"
    echo "removed certificates with CN=$CURRENT_CN from $KEYCHAIN"
    ;;
  reset)
    require_macos_security
    delete_by_common_name "$CURRENT_CN"
    for cn in "${LEGACY_CNS[@]}"; do
      delete_by_common_name "$cn"
    done
    install_cert
    echo "reset MITM CA trust in $KEYCHAIN"
    fingerprint
    ;;
  status)
    status
    ;;
  *)
    echo "Usage: $0 {install|uninstall|reset|status}" >&2
    exit 2
    ;;
esac
