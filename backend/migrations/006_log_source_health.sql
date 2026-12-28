ALTER TABLE log_sources ADD COLUMN IF NOT EXISTS display_name VARCHAR(255);
ALTER TABLE log_sources ADD COLUMN IF NOT EXISTS source_kind VARCHAR(20) DEFAULT 'File'
    CHECK (source_kind IN ('File', 'Network', 'API'));
