-- 001_initial.sql
-- Initial schema: executions, evidence metadata, plans, plugin registry state.
-- Large artifacts belong in object storage; this table holds metadata + hashes.

CREATE TABLE IF NOT EXISTS executions (
    execution_id   TEXT PRIMARY KEY,
    plan_id        TEXT,
    assessment_id  TEXT NOT NULL,
    trace_id       TEXT NOT NULL,
    plugin_id      TEXT NOT NULL,
    plugin_version TEXT,
    plugin_digest  TEXT,
    target         TEXT NOT NULL,
    state          TEXT NOT NULL,
    error_code     TEXT,
    error          TEXT,
    started_at     TEXT,
    finished_at    TEXT,
    output_hash    TEXT
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id    TEXT PRIMARY KEY,
    asset          TEXT NOT NULL,
    kind           TEXT NOT NULL,
    data           TEXT,
    plugin_id      TEXT NOT NULL,
    execution_id   TEXT,
    assessment_id  TEXT,
    trace_id       TEXT,
    content_hash   TEXT NOT NULL,
    confidence     REAL,
    collected_at   TEXT
);

CREATE TABLE IF NOT EXISTS plans (
    plan_id        TEXT PRIMARY KEY,
    workflow_id    TEXT,
    skill_id       TEXT,
    target         TEXT,
    state          TEXT NOT NULL,
    policy_snapshot_id TEXT,
    plan_digest    TEXT,
    created_at     TEXT
);

CREATE TABLE IF NOT EXISTS plugins (
    plugin_id      TEXT PRIMARY KEY,
    version        TEXT NOT NULL,
    digest         TEXT NOT NULL,
    install_state  TEXT NOT NULL,
    trust          TEXT,
    publisher      TEXT,
    risk           TEXT,
    enabled        INTEGER NOT NULL DEFAULT 0,
    registered_at  TEXT
);

CREATE INDEX IF NOT EXISTS idx_evidence_execution ON evidence (execution_id);
CREATE INDEX IF NOT EXISTS idx_evidence_asset ON evidence (asset);
CREATE INDEX IF NOT EXISTS idx_executions_assessment ON executions (assessment_id);
