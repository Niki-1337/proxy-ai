ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS mutation_score JSONB,
    ADD COLUMN IF NOT EXISTS mutation_warnings INT;
