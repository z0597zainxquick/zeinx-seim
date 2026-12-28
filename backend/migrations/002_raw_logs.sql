-- =============================================================================
-- ZEINX CYBER — Migration 002: raw_logs table
-- Stores every ingested log line before/regardless of detection analysis.
-- Run this AFTER zeinx_schema.sql
-- =============================================================================

CREATE TABLE raw_logs (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    host_id      UUID REFERENCES hosts(id) ON DELETE SET NULL,
    source_type  VARCHAR(50) NOT NULL,       -- 'linux_auth', 'linux_syslog', 'windows_event', ...
    event_type   VARCHAR(100),               -- best-effort parsed label, e.g. 'ssh_failed_login'
    username     VARCHAR(255),
    source_ip    INET,
    raw_message  TEXT NOT NULL,
    received_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Ingestion is high-volume + append-only: index what the dashboard will query most.
CREATE INDEX idx_raw_logs_received_at ON raw_logs (received_at DESC);
CREATE INDEX idx_raw_logs_event_type  ON raw_logs (event_type);
CREATE INDEX idx_raw_logs_host_id     ON raw_logs (host_id);
