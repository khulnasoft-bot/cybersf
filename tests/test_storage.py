from pentest.core.event_bus import EventBus
from pentest.core.registry import PluginRegistry
from pentest.core.runtime import Runtime
from pentest.models.scope import Scope
from pentest.storage.db import SQLiteStore, applied_migrations, apply_migrations

from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PLUGINS = REPO / "plugins"


def test_migrations_apply_idempotently(tmp_path):
    store = SQLiteStore(path=tmp_path / "pentest.db")
    assert "001_initial" in applied_migrations(store.conn)
    ran = apply_migrations(store.conn)
    assert ran == []  # already applied, nothing re-runs


def test_migrations_reject_bad_sql(tmp_path):
    from pentest.storage.db import MigrationError, apply_migrations, open_store

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "001_bad.sql").write_text("CREATE TABLE NOT A TABLE;")
    conn = open_store(tmp_path / "pentest.db")
    with pytest.raises(MigrationError):
        apply_migrations(conn, bad_dir)


def test_store_persists_execution(tmp_path):
    store = SQLiteStore(path=tmp_path / "pentest.db")
    store.save_execution(
        {
            "execution_id": "exec_1",
            "assessment_id": "asmt_1",
            "trace_id": "trc_1",
            "plugin": "discovery.dns-enum",
            "target": "example.com",
            "state": "completed",
            "error_code": "",
            "error": "",
            "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:00:01+00:00",
            "output": {"records": 1},
        }
    )
    rows = store.list_executions()
    assert len(rows) == 1
    assert rows[0]["execution_id"] == "exec_1"
    assert rows[0]["state"] == "completed"


def test_store_persists_evidence(tmp_path):
    from pentest.models.artifacts import Evidence

    store = SQLiteStore(path=tmp_path / "pentest.db")
    evidence = Evidence(
        id="evd_1",
        asset="example.com",
        kind="dns.record",
        data={"type": "A", "value": "1.2.3.4"},
        plugin_id="discovery.dns-enum",
    )
    store.save_evidence(evidence.to_dict())
    rows = store.list_evidence(asset="example.com")
    assert len(rows) == 1
    assert rows[0]["content_hash"] == evidence.content_hash


def test_durable_execution_across_restart(tmp_path):
    """Plan -> execution -> evidence is persisted end-to-end and readable after a "restart"."""
    db = tmp_path / "pentest.db"
    store = SQLiteStore(path=db)
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    runtime = Runtime(
        registry,
        scope=Scope.from_dict({"allowed_domains": ["example.com"]}),
        event_bus=EventBus(),
        store=store,
    )
    plan = runtime.planning_engine(registry).plan(["dns.discovery", "http.probe"], "example.com")
    executions = runtime.execute_plan(plan, approved=True)
    assert all(e.state.value == "completed" for e in executions)
    assessment_id = plan.assessment_id

    # "Restart": a brand-new runtime attached to the same store.
    store2 = SQLiteStore(path=db)
    runtime2 = Runtime(
        PluginRegistry(),
        scope=Scope.from_dict({"allowed_domains": ["example.com"]}),
        event_bus=EventBus(),
        store=store2,
    )
    recovered = runtime2.recover_assessment(assessment_id)
    assert {e["execution_id"] for e in recovered["executions"]} == {e.id for e in executions}
    assert all(e["state"] == "completed" for e in recovered["executions"])
    assert len(recovered["plans"]) == 1
    assert recovered["plans"][0]["plan_id"] == plan.plan_id
    assert recovered["plans"][0]["plan_digest"] == plan.plan_digest


def test_evidence_persisted_end_to_end(tmp_path):
    db = tmp_path / "pentest.db"
    store = SQLiteStore(path=db)
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    runtime = Runtime(
        registry,
        scope=Scope.from_dict({"allowed_domains": ["example.com"]}),
        event_bus=EventBus(),
        store=store,
    )
    runtime.execute(runtime.registry.get("discovery.dns-enum"), "example.com")
    evidence = store.list_evidence(asset="example.com")
    assert len(evidence) >= 1
    assert evidence[0]["content_hash"]


def test_certification_record_is_durable(tmp_path):
    from pentest.core.registry import PluginRegistry

    store = SQLiteStore(path=tmp_path / "pentest.db")
    registry = PluginRegistry()
    registry.store = store
    registry.discover(PLUGINS)
    report = registry.certify("discovery.dns-enum")
    assert report["certification_id"]
    assert report["result_digest"]
    assert report["tests_run"] == 7
    assert report["tests_failed"] == 0
    records = store.list_certifications(plugin_id="discovery.dns-enum")
    assert len(records) >= 1
    assert records[-1]["result_digest"] == report["result_digest"]
    assert records[-1]["certified"] == 1
