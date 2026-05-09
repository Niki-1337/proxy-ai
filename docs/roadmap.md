# Roadmap

This roadmap is intentionally conservative. Proxy AI should not become a feature
pile that breaks developer workflows.

## Community roadmap

- Improve scanner precision and reduce false positives.
- Expand provider coverage while keeping request parsing generic.
- Add more golden corpus tests for code, YAML, SQL, `.env`, logs, and docs.
- Improve admin readability for Markdown and streamed responses.
- Harden local proxy lifecycle on macOS.
- Document Linux and gateway deployment patterns.

## Enterprise roadmap

- OIDC/SAML/SCIM identity integrations.
- SIEM webhook destinations, retry status, and delivery health.
- Policy exception approval workflow.
- KMS/Vault-backed encryption and key rotation.
- Advanced RBAC and dual-control forensic access.
- Provider/model allowlists and routing policies.
- Compliance evidence exports.
- Agent firewall for tool calls, shell commands, MCP, and external actions.
