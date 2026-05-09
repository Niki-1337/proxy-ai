ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS identity_source TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_events_identity_source
    ON audit_events (identity_source);
