ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS policy_id TEXT,
    ADD COLUMN IF NOT EXISTS policy_version TEXT,
    ADD COLUMN IF NOT EXISTS policy_rule_id TEXT,
    ADD COLUMN IF NOT EXISTS policy_rule_name TEXT,
    ADD COLUMN IF NOT EXISTS policy_action TEXT,
    ADD COLUMN IF NOT EXISTS decision_reason TEXT,
    ADD COLUMN IF NOT EXISTS disable_rehydration BOOLEAN NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS idx_audit_events_policy_id_version
    ON audit_events (policy_id, policy_version);

CREATE INDEX IF NOT EXISTS idx_audit_events_policy_rule_id
    ON audit_events (policy_rule_id);
