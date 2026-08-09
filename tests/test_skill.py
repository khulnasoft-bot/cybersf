from pathlib import Path

from pentest.core.event_bus import EventBus
from pentest.core.registry import PluginRegistry
from pentest.core.runtime import Runtime
from pentest.models.scope import Scope
from pentest.skills.engine import SkillEngine

REPO = Path(__file__).resolve().parents[1]
SKILLS = REPO / "skills" / "web-asset-enumeration"


def _engine() -> tuple[SkillEngine, Runtime]:
    registry = PluginRegistry()
    registry.discover(REPO / "plugins")
    runtime = Runtime(
        registry,
        scope=Scope.from_dict({"allowed_domains": ["example.com"]}),
        event_bus=EventBus(),
    )
    return SkillEngine(registry, runtime), runtime


def test_skill_load_and_run():
    engine, _ = _engine()
    skill = engine.load(str(SKILLS))
    assert skill.id == "skill.web.asset-enumeration"

    run = engine.run(skill, "example.com")
    assert run.status() == "completed"
    plugins_run = [e.plugin.id for e in run.executions]
    assert "discovery.dns-enum" in plugins_run
    assert "discovery.http-probe" in plugins_run
    assert all(e.state.value == "completed" for e in run.executions)


def test_skill_executions_have_lineage():
    engine, runtime = _engine()
    skill = engine.load(str(SKILLS))
    run = engine.run(skill, "example.com")
    for execution in run.executions:
        assert execution.trace_id
        assert execution.assessment_id
