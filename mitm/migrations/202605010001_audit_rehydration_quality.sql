ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS outbound_validation_status TEXT,
    ADD COLUMN IF NOT EXISTS outbound_validation_warnings INT,
    ADD COLUMN IF NOT EXISTS response_rehydration_status TEXT,
    ADD COLUMN IF NOT EXISTS unrestored_placeholders_count INT;
