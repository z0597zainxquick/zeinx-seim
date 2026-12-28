-- =============================================================================
-- ZEINX CYBER — Migration 003: Honeypot detection rule
-- Run this AFTER zeinx_schema.sql and 002_raw_logs.sql
-- =============================================================================

INSERT INTO detection_rules (name, description, severity, condition_pattern)
VALUES (
    'Honeypot Triggered',
    'Any connection to the decoy honeypot listener has no legitimate explanation — treated as malicious by design.',
    'critical',
    'tcp_connect port=8888'
);
