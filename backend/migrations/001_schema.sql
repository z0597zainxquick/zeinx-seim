=========================
-- ZEINX CYBER — SIEM Database Schema
-- Engine: PostgreSQL 14+
-- =============================================================================

-- Enable UUID generation (cleaner than serial IDs for a security product)
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- -----------------------------------------------------------------------------
-- 1. users — accounts that can log into the console
-- -----------------------------------------------------------------------------
CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username      VARCHAR(50)  NOT NULL UNIQUE,
    email         VARCHAR(255) UNIQUE,
    password_hash TEXT         NOT NULL,          -- store bcrypt/argon2 hash, never plaintext
    role          VARCHAR(20)  NOT NULL DEFAULT 'analyst'
                  CHECK (role IN ('admin', 'analyst', 'viewer')),
    is_active     BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_login_at TIMESTAMPTZ
);

-- -----------------------------------------------------------------------------
-- 2. hosts — monitored machines/assets
-- -----------------------------------------------------------------------------
CREATE TABLE hosts (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname    VARCHAR(255) NOT NULL UNIQUE,
    ip_address  INET,
    os_type     VARCHAR(20) NOT NULL CHECK (os_type IN ('windows', 'linux', 'macos', 'network', 'other')),
    status      VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'offline', 'decommissioned')),
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ
);

-- -----------------------------------------------------------------------------
-- 3. log_sources — where each host's logs come from
-- -----------------------------------------------------------------------------
CREATE TABLE log_sources (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    host_id     UUID NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    source_type VARCHAR(50) NOT NULL,   -- e.g. 'auth.log', 'winlogbeat', 'syslog', 'sysmon'
    is_enabled  BOOLEAN NOT NULL DEFAULT TRUE,
    last_ingested_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- 4. detection_rules — logic used to raise alerts
-- -----------------------------------------------------------------------------
CREATE TABLE detection_rules (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name             VARCHAR(255) NOT NULL,
    description      TEXT,
    severity         VARCHAR(20) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    condition_pattern TEXT NOT NULL,     -- e.g. regex, query fragment, or rule-engine expression
    is_enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- 5. alerts — the core security events surfaced to analysts
-- -----------------------------------------------------------------------------
CREATE TABLE alerts (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id      UUID REFERENCES detection_rules(id) ON DELETE SET NULL,
    host_id      UUID REFERENCES hosts(id) ON DELETE SET NULL,
    severity     VARCHAR(20) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    message      TEXT NOT NULL,
    source_ip    INET,
    status       VARCHAR(20) NOT NULL DEFAULT 'open'
                 CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
    assigned_to  UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at  TIMESTAMPTZ
);

-- -----------------------------------------------------------------------------
-- 6. alert_audit_log — every action taken on an alert, for accountability
-- -----------------------------------------------------------------------------
CREATE TABLE alert_audit_log (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_id   UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    user_id    UUID REFERENCES users(id) ON DELETE SET NULL,
    action     VARCHAR(50) NOT NULL,   -- e.g. 'status_change', 'assigned', 'comment'
    note       TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- Indexes — the dashboard's most common queries are:
--   "latest alerts", "alerts by severity", "alerts for a host", "search by rule"
-- =============================================================================
CREATE INDEX idx_alerts_created_at   ON alerts (created_at DESC);
CREATE INDEX idx_alerts_severity     ON alerts (severity);
CREATE INDEX idx_alerts_status       ON alerts (status);
CREATE INDEX idx_alerts_host_id      ON alerts (host_id);
CREATE INDEX idx_log_sources_host_id ON log_sources (host_id);
CREATE INDEX idx_audit_alert_id      ON alert_audit_log (alert_id);

-- =============================================================================
-- Seed data — enough to test the dashboard end-to-end before real ingestion
-- =============================================================================
INSERT INTO users (username, email, password_hash, role)
VALUES ('admin', 'admin@zeinxcyber.local', 'REPLACE_WITH_REAL_BCRYPT_HASH', 'admin');

INSERT INTO hosts (hostname, ip_address, os_type)
VALUES
  ('WIN-DC01.corp.local', '10.0.0.5', 'windows'),
  ('srv-linux-04', '10.0.0.14', 'linux');

INSERT INTO detection_rules (name, description, severity, condition_pattern)
VALUES
  ('Failed logon burst', 'More than 5 failed logons within 60 seconds', 'high', 'failed_logon_count >= 5 IN 60s'),
  ('Suspicious PowerShell EncodedCommand', 'PowerShell invoked with -EncodedCommand flag', 'critical', 'process = powershell.exe AND args CONTAINS "-EncodedCommand"');
