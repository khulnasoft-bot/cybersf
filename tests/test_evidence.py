from pathlib import Path

from pentest.models.artifacts import Evidence, hash_content
from pentest.provenance.lineage import new_execution_id, new_trace_id
from pentest.sdk.context import PluginContext

REPO = Path(__file__).resolve().parents[1]


def test_hash_is_deterministic():
    payload = {"a": 1, "b": [2, 3], "c": "x"}
    assert hash_content(payload) == hash_content({"c": "x", "b": [2, 3], "a": 1})


def test_hash_differs_across_content():
    assert hash_content({"port": 443}) != hash_content({"port": 8443})


def test_evidence_provenance_and_hash():
    from pentest.core.event_bus import EventBus

    ctx = PluginContext(
        target="example.com",
        execution_id=new_execution_id(),
        plugin_id="discovery.http-probe",
        trace_id=new_trace_id(),
        assessment_id="asmt_1",
        event_bus=EventBus(),
    )
    evidence = ctx.record_evidence("service", {"host": "example.com", "port": 443})
    assert evidence.id.startswith("evd_")
    assert evidence.content_hash == hash_content(
        {"asset": "example.com", "kind": "service", "data": {"host": "example.com", "port": 443}}
    )
    provenance = evidence.provenance()
    assert provenance["source_plugin"] == "discovery.http-probe"
    assert provenance["execution_id"] == ctx.execution_id
    assert provenance["trace_id"] == ctx.trace_id
    assert provenance["content_hash"] == evidence.content_hash


def test_evidence_events_carried_lineage():
    from pentest.core.event_bus import EventBus

    bus = EventBus()
    ctx = PluginContext(
        target="example.com",
        execution_id=new_execution_id(),
        plugin_id="p.x",
        trace_id=new_trace_id(),
        assessment_id="asmt_1",
        event_bus=bus,
    )
    ctx.record_evidence("host", {"ip": "1.2.3.4"})
    created = [e for e in bus.history("evidence.created")]
    assert len(created) == 1
    event = created[0]
    assert event.execution_id == ctx.execution_id
    assert event.trace_id == ctx.trace_id
    assert event.schema_version >= 1
    assert event.event_id.startswith("evt_")


def test_event_idempotency_keys():
    from pentest.core.event_bus import EventBus

    bus = EventBus()
    e1 = bus.emit("service.detected", {"host": "a"})
    e2 = bus.emit("service.detected", {"host": "a"})
    assert e1.event_id != e2.event_id  # consumers dedupe on event_id
    assert len({e.event_id for e in bus.history()}) == 2
