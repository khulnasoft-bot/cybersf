from pathlib import Path

from pentest.core.event_bus import EventBus
from pentest.core.registry import PluginRegistry
from pentest.core.runtime import Runtime
from pentest.models.scope import Scope

REPO = Path(__file__).resolve().parents[1]
PLUGINS = REPO / "plugins"


def _runtime(allowed_domains, **scope_kwargs) -> Runtime:
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    scope = Scope.from_dict({"allowed_domains": allowed_domains, **scope_kwargs})
    return Runtime(registry, scope=scope, event_bus=EventBus())


def test_execution_in_scope_succeeds():
    runtime = _runtime(["example.com"])
    plugin = runtime.registry.get("discovery.dns-enum")
    execution = runtime.execute(plugin, "example.com")
    assert execution.state.value == "completed"
    assert execution.error == ""
    assert execution.state_machine.state.value == "completed"
    assert execution.canonical is not None
    assert execution.canonical.pinned is True


def test_execution_out_of_scope_blocked():
    runtime = _runtime(["example.com"])
    plugin = runtime.registry.get("discovery.dns-enum")
    execution = runtime.execute(plugin, "evil.org")
    assert execution.state.value == "blocked"
    assert execution.error_code == "E_SCOPE_DENIED"
    assert "not within the authorized scope" in execution.error


def test_blocked_execution_emits_event():
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    scope = Scope.from_dict({"allowed_domains": ["example.com"]})
    runtime = Runtime(registry, scope=scope, event_bus=EventBus())
    runtime.execute(registry.get("discovery.dns-enum"), "evil.org")
    assert any(e.type == "execution.blocked" for e in runtime.event_bus.history())


def test_audit_trail_recorded():
    runtime = _runtime(["example.com"])
    runtime.execute(runtime.registry.get("discovery.dns-enum"), "example.com")
    assert len(runtime.audit) == 1
    record = runtime.audit[0]
    assert record["plugin"] == "discovery.dns-enum"
    assert record["target"] == "example.com"
    assert record["state"] == "completed"
    assert record["plugin_digest"]
    assert record["trace_id"]


def test_execution_state_transitions_are_ordered():
    runtime = _runtime(["example.com"])
    execution = runtime.execute(runtime.registry.get("discovery.dns-enum"), "example.com")
    assert execution.started_at and execution.finished_at
    assert execution.trace_id
    assert execution.assessment_id
    assert execution.id.startswith("exec_")
