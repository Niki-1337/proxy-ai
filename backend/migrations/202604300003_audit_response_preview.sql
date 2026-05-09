ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS response_status INT,
    ADD COLUMN IF NOT EXISTS response_preview TEXT;
