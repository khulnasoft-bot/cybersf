-- 003_certifications.sql
-- Durable, reproducible certification records.
CREATE TABLE IF NOT EXISTS certifications (
    certification_id   TEXT PRIMARY KEY,
    plugin_id          TEXT NOT NULL,
    plugin_version     TEXT,
    plugin_digest      TEXT,
    certified          INTEGER NOT NULL,
    tests_run          INTEGER NOT NULL,
    tests_passed       INTEGER NOT NULL,
    tests_failed       INTEGER NOT NULL,
    framework_version  TEXT,
    policy_version     TEXT,
    result_digest      TEXT NOT NULL,
    certified_at       TEXT
);

CREATE INDEX IF NOT EXISTS idx_certifications_plugin ON certifications (plugin_id);
