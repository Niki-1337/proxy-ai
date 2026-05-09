# AI Gateway Admin

React/Vite admin console for AI Sanitization Gateway audit events.

## Local development

```bash
npm install
npm run dev
```

Open `http://127.0.0.1:5173`.

By default the dev server proxies API requests to `http://127.0.0.1:3000`.

For local role-bound admin tokens, set:

```bash
VITE_ADMIN_ROLE_TOKENS='viewer=...,auditor=...,security-admin=...' npm run dev
```
