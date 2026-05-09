CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    client_type TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT,
    user_identifier TEXT,
    project_path TEXT,
    decision TEXT NOT NULL,
    risk_score INT NOT NULL,
    findings_count INT NOT NULL,
    sanitized_preview TEXT,
    request_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_findings (
    id UUID PRIMARY KEY,
    event_id UUID NOT NULL REFERENCES audit_events(id) ON DELETE CASCADE,
    finding_type TEXT NOT NULL,
    subtype TEXT NOT NULL,
    severity TEXT NOT NULL,
    redacted_text TEXT NOT NULL,
    confidence REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created_at ON audit_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_findings_event_id ON audit_findings (event_id);
