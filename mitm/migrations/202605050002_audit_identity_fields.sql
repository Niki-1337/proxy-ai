ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS actor_id TEXT,
    ADD COLUMN IF NOT EXISTS actor_email TEXT,
    ADD COLUMN IF NOT EXISTS actor_groups TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS app TEXT,
    ADD COLUMN IF NOT EXISTS source TEXT,
    ADD COLUMN IF NOT EXISTS source_host TEXT,
    ADD COLUMN IF NOT EXISTS service_account_id TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_events_actor_email
    ON audit_events (actor_email);

CREATE INDEX IF NOT EXISTS idx_audit_events_app
    ON audit_events (app);

CREATE INDEX IF NOT EXISTS idx_audit_events_actor_groups
    ON audit_events USING GIN (actor_groups);
