## Summary

Describe what changed and why.

## Testing

- [ ] `cargo test` in `backend/` if backend changed
- [ ] `cargo test --bin mitm_proxy` in `mitm/` if MITM changed
- [ ] `npm run build` in `admin/` if admin changed

## Security / privacy checklist

- [ ] No real secrets, PII, private keys, `.env`, `.mitm`, logs, or generated release artifacts are included
- [ ] Audit/export behavior does not expose raw sensitive values unexpectedly
- [ ] Sanitization changes preserve code shape where applicable
- [ ] MITM/proxy changes include a rollback or safe failure path
