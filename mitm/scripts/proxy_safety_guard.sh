#!/usr/bin/env bash
set -euo pipefail

SERVICE="${1:-Wi-Fi}"
DELAY_SECONDS="${2:-180}"

sleep "${DELAY_SECONDS}"

networksetup -setwebproxystate "${SERVICE}" off || true
networksetup -setsecurewebproxystate "${SERVICE}" off || true
networksetup -setproxyautodiscovery "${SERVICE}" off || true
networksetup -setautoproxystate "${SERVICE}" off || true

echo "proxy safety guard: disabled HTTP/HTTPS proxy for ${SERVICE} after ${DELAY_SECONDS}s"
