# Contributing to Proxy AI

Thanks for helping improve Proxy AI. This project sits in a sensitive part of
developer workflows, so we care about correctness, privacy, and operational
safety more than cleverness.

## Ground rules

- Do not commit real secrets, tokens, private keys, customer data, or production
  hostnames.
- Use synthetic test data in issues, tests, screenshots, and fixtures.
- Keep code-shape preservation in mind. A sanitizer that breaks pasted source
  code is not safe for developer workflows.
- Prefer small, reviewable pull requests with tests.

## Development setup

Backend:

```bash
cd backend
cargo test
```

MITM:

```bash
cd mitm
cargo test --bin mitm_proxy
```

Admin:

```bash
cd admin
npm ci
npm run build
```

## Pull request checklist

- [ ] Tests were added or updated where behavior changed.
- [ ] `cargo fmt --all` was run for Rust changes.
- [ ] `cargo test` or the relevant package tests pass.
- [ ] `npm run build` passes for admin changes.
- [ ] No secrets, local CA keys, `.env` files, or generated artifacts are included.
- [ ] README/docs were updated when user-facing behavior changed.

## Security reports

Please do not report vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).
