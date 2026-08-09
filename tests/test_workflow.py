from pathlib import Path

from pentest.core.event_bus import EventBus
from pentest.core.registry import PluginRegistry
from pentest.core.runtime import Runtime
from pentest.models.scope import Scope
from pentest.workflows.engine import WorkflowEngine

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / "workflows" / "web-assessment"


def _engine() -> WorkflowEngine:
    registry = PluginRegistry()
    registry.discover(REPO / "plugins")
    runtime = Runtime(
        registry,
        scope=Scope.from_dict({"allowed_domains": ["example.com"]}),
        event_bus=EventBus(),
    )
    return WorkflowEngine(runtime)


def test_workflow_load_and_run():
    engine = _engine()
    workflow = engine.load(str(WORKFLOW))
    assert workflow.name == "web-assessment"
    assert [s.capability for s in workflow.steps] == ["dns.discovery", "http.probe"]

    run = engine.run(workflow, "example.com")
    assert run.status() == "completed"
    assert all(e.state.value == "completed" for e in run.executions)
