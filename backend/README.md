# AI Gateway Backend

Rust backend/API for AI Sanitization Gateway.

It scans provider-compatible requests, sanitizes sensitive values, writes audit events/findings to PostgreSQL, and exposes admin API endpoints.

## Local development

```bash
cp .env.example .env
docker compose up -d postgres
cargo run --bin ai-sanitization-gateway
```

Health check:

```bash
curl http://127.0.0.1:3000/health
```

## Endpoints

- `GET /health`
- `POST /openai/v1/chat/completions`
- `POST /openai/v1/responses`
- `POST /anthropic/v1/messages`
- `GET /api/v1/audit/events`

## Notes

Do not commit `.env`, audit exports, private keys, or release artifacts.
