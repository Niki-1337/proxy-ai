# AI Gateway MITM

Transparent HTTPS proxy / MITM mode for AI Sanitization Gateway.

The proxy intercepts configured AI-provider hosts, sanitizes outbound prompts, stores audit metadata, and rehydrates placeholders in provider responses.

## Local development

```bash
cp .env.example .env
cargo run --bin mitm_proxy
```

Default local proxy bind:

```bash
MITM_PROXY_BIND=127.0.0.1:3128
```

## macOS guarded proxy lifecycle

Use the safe wrapper instead of changing system proxy manually:

```bash
cargo build --bin mitm_proxy
scripts/mitm_system_proxy.sh start
scripts/mitm_system_proxy.sh status
scripts/mitm_system_proxy.sh stop
```

The script disables system proxy before stopping/restarting MITM, preventing local internet breakage.

## macOS transparent local capture (pf)

Some native clients do not honor macOS System Proxy or `HTTP_PROXY`/`HTTPS_PROXY`.
For those clients the community build includes an experimental transparent mode
based on macOS `pf`.

Important: `pf` is packet-level. It cannot exclude a specific process from an
`rdr` rule. If MITM and the application run on the same host, the MITM process
can redirect its own upstream connection back into itself. For same-host
developer tooling, prefer explicit proxy/env injection. Use `pf` safely when the
gateway host is separate from client source IPs, or only for short lab tests
with the explicit acknowledgement below.

Start MITM with an additional raw TLS listener:

```bash
MITM_TRANSPARENT_ENABLED=true \
MITM_TRANSPARENT_BIND=127.0.0.1:3130 \
cargo run --bin mitm_proxy
```

Then install/refresh the local `pf` redirect rules in another terminal:

```bash
MITM_TRANSPARENT_CLIENTS="192.168.1.20 192.168.1.21" \
sudo -E scripts/mitm_transparent_pf.sh start
sudo scripts/mitm_transparent_pf.sh status
```

`MITM_TRANSPARENT_CLIENTS` is strongly recommended for gateway mode. It limits
redirection to known client IPs/subnets so the gateway's own upstream traffic is
not in scope.

For a same-host lab test only:

```bash
MITM_TRANSPARENT_ACK_LOCAL_LOOP_RISK=1 \
sudo -E scripts/mitm_transparent_pf.sh start
```

Stop transparent capture before stopping MITM:

```bash
sudo scripts/mitm_transparent_pf.sh stop
```

Remove the managed `/etc/pf.conf` anchor completely:

```bash
sudo scripts/mitm_transparent_pf.sh uninstall
```

Default transparent domains:

```bash
claude.ai api.anthropic.com a-api.anthropic.com anthropic.com
```

Override them when needed:

```bash
MITM_TRANSPARENT_DOMAINS="claude.ai api.anthropic.com a-api.anthropic.com" \
sudo -E scripts/mitm_transparent_pf.sh start
```

Notes:

- This mode redirects resolved IPv4 targets on the default interface to the
  local transparent listener.
- The start command refuses to install rules unless the transparent listener is
  reachable and the local-loop risk is explicitly acknowledged.
- Refresh the rules if provider DNS changes: `sudo scripts/mitm_transparent_pf.sh refresh`.
- The transparent listener intentionally advertises HTTP/1.1 only. If a client
  requires HTTP/2-only transport, it will need the future Network Extension/TUN
  agent path.
- This is local development tooling. Enterprise packaging should wrap the same
  lifecycle with health checks, rollback, and MDM/agent controls.

## macOS local CA trust

The community build uses its own development CA name by default:

```bash
MITM_CA_COMMON_NAME="AI Gateway Community MITM CA"
```

If Chrome shows `NET::ERR_CERT_AUTHORITY_INVALID`, reset local trust and remove old duplicate demo CAs:

```bash
scripts/mitm_ca_macos.sh reset
```

This installs `.mitm/ai-gateway-mitm-ca.pem` into the login keychain as a trusted SSL root and removes old demo CAs named `AI Sanitization Gateway MITM CA` / `AI Gateway MITM CA`.

For Claude Code / Node-based clients, also export the CA explicitly:

```bash
export NODE_EXTRA_CA_CERTS="$PWD/.mitm/ai-gateway-mitm-ca.pem"
```

## Customer CA CSR

```bash
cargo run --bin ai-gateway -- cert csr \
  --cn "AI Gateway MITM Intermediate" \
  --out ai-gateway.csr \
  --key-out ai-gateway.key
```

The corporate CA should sign the CSR with `BasicConstraints CA:TRUE`. Do not request or store a customer's corporate root private key.

Do not commit `.mitm/`, CA private keys, logs, or release artifacts.
