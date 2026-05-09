# Open-core boundary

Proxy AI Community is the open-source core. It is meant to be useful on its own
for developers, small teams, demos, local testing, and security research.

## Community

Included:

- API proxy for OpenAI-compatible and Anthropic-compatible requests.
- Local HTTPS MITM proxy.
- Scanner for secrets, PII, internal infra, source code, documents, and prompt injection.
- Code-shape preserving sanitization.
- Signed placeholders and response rehydration.
- Basic policy engine.
- Trusted-header identity attribution.
- PostgreSQL audit store with safe previews.
- Hash-chain audit integrity checks.
- Retention purge.
- Prometheus metrics.
- Admin console for audit review, diff view, health, self-check, export, and simulation.

## Enterprise

Kept commercial:

- SIEM webhook destinations and delivery management.
- OIDC/SAML/SCIM identity integrations.
- Policy exception request/approval/revoke workflow.
- Offline license and capability enforcement.
- Sensitive/forensic export controls.
- KMS/Vault-managed encryption keys.
- Advanced RBAC and dual-control approval flows.
- Compliance evidence packs.
- Agent firewall and tool-call governance.

## Why this split

The community version should be easy to trust, inspect, and run. Enterprise
features focus on organizational controls: identity, approvals, compliance,
centralized logging, key management, and governed operations.
