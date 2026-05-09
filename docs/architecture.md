# Architecture

Proxy AI can run as an API gateway, a local HTTPS MITM proxy, or both.

## Request lifecycle

1. A developer tool sends a request to an AI provider.
2. Proxy AI extracts prompt-like text from the request body.
3. The scanner finds sensitive values and risky context.
4. The policy engine decides whether to allow, sanitize, shadow, warn, or block.
5. The sanitizer replaces sensitive values with signed `__GWV1_*__` placeholders.
6. The sanitized request is forwarded to the upstream provider.
7. The provider response is rehydrated locally before being returned.
8. A safe audit event is written to PostgreSQL.

## Components

### Backend

The backend exposes OpenAI-compatible and Anthropic-compatible endpoints,
policy simulation, audit APIs, health endpoints, and metrics.

### MITM

The MITM proxy handles browser and desktop AI clients that talk directly to
provider domains. It generates local leaf certificates from a local or
customer-signed CA and forwards sanitized traffic upstream.

### Admin

The admin console is a local/team review UI for audit events, findings, diffs,
health checks, self-checks, export, and policy simulation.

## Data model

Audit events store safe previews and metadata. Raw sensitive values are not
stored by default. Replacement maps are scoped to request/session handling and
are used for response rehydration.

## Security boundaries

The community edition is intended for local/team use and evaluation. Enterprise
controls such as OIDC, SIEM delivery management, exception approval workflows,
KMS/Vault-backed keys, and sensitive forensic export are intentionally outside
the community tree.
