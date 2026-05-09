ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS previous_event_hash TEXT,
    ADD COLUMN IF NOT EXISTS event_hash TEXT;

ALTER TABLE audit_findings
    ADD COLUMN IF NOT EXISTS matched_text_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_events_event_hash
    ON audit_events (event_hash);

CREATE INDEX IF NOT EXISTS idx_audit_events_previous_event_hash
    ON audit_events (previous_event_hash);

CREATE INDEX IF NOT EXISTS idx_audit_findings_matched_text_hash
    ON audit_findings (matched_text_hash);
