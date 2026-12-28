CREATE TABLE security_assessments (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    host_id     UUID REFERENCES hosts(id) ON DELETE CASCADE,
    port_scan   JSONB,
    reputation  JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    risk_score  INTEGER
);
CREATE INDEX idx_security_assessments_host_id ON security_assessments (host_id);
