-- 002_extend_executions.sql
-- Extend execution records with the Phase 1.5 plan/trust surface so a restarted
-- framework can reconstruct full state without re-running plugins.
-- Uses ALTER TABLE ... ADD COLUMN guarded by a runtime check in apply (SQLite
-- has no IF NOT EXISTS for columns); the store skips duplicate columns.

ALTER TABLE executions ADD COLUMN plugin_risk TEXT;
ALTER TABLE executions ADD COLUMN plugin_trust TEXT;
ALTER TABLE executions ADD COLUMN isolation TEXT;
ALTER TABLE executions ADD COLUMN permissions TEXT;
