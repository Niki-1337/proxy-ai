ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS raw_request_preview TEXT,
    ADD COLUMN IF NOT EXISTS rehydrated_response_preview TEXT;

ALTER TABLE audit_findings
    ADD COLUMN IF NOT EXISTS matched_text TEXT;
