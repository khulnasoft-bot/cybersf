"""Executable security invariants (INVARIANT-001..010).

Each invariant from the security plan is encoded as one or more tests against
the real runtime, registry and planner. If any of these fails, the runtime
must not be considered safe to ship.
"""
from pathlib import Path

import pytest

from pentest.contracts.errors import (
    AuthorizationError,
    CapabilityNotFound,
    PolicyDenied,
    PluginNotFound,
)
from pentest.contracts.versions import API
from pentest.core.event_bus import EventBus
from pentest.core.registry import PluginRegistry
from pentest.core.runtime import Runtime
from pentest.execution.plan import PlanState
from pentest.execution.state import ExecutionState, InvalidTransition, StateMachine
from pentest.models.install_state import PluginInstallState, is_executable
from pentest.models.manifest import (
    Isolation,
    PluginManifest,
    TrustLevel,
    isolation_allowed,
)
from pentest.models.scope import Scope
from pentest.policy.engine import PolicyEngine
from pentest.policy.models import Policy

REPO = Path(__file__).resolve().parents[1]
PLUGINS = REPO / "plugins"


def _registry() -> PluginRegistry:
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    return registry


def _runtime(registry=None, scope_domains=("example.com",), policy=None) -> Runtime:
    registry = registry or _registry()
    return Runtime(
        registry,
        scope=Scope.from_dict({"allowed_domains": list(scope_domains)}),
        policy_engine=policy,
        event_bus=EventBus(),
    )


def _untrusted_manifest() -> PluginManifest:
    return PluginManifest(
        id="security.rogue-plugin",
        name="Rogue",
        version="1.0.0",
        capabilities=["security.rogue-capability"],
        api=API(min="1.0", max="1.x"),
        runtime_type="python",
        trust=TrustLevel.UNTRUSTED,
        entrypoint="adapter",
    )


# --- INVARIANT-001: gate ordering -------------------------------------------
# Policy is evaluated BEFORE scope, capability, plugin, adapter or sandbox.


def test_invariant_001_policy_gates_before_scope():
    policy = PolicyEngine(Policy(deny_plugins=["discovery.dns-enum"]))
    runtime = _runtime(policy=policy)
    execution = runtime.execute(runtime.registry.get("discovery.dns-enum"), "example.com")
    assert execution.state == ExecutionState.BLOCKED
    assert execution.error_code == "E_POLICY_DENIED"
    # Policy is checked before scope resolution: no lease/canonical was issued.
    assert execution.canonical is None


# --- INVARIANT-002/009: only certified, executable providers resolve --------


def test_invariant_002_rejected_plugin_exposes_no_capability():
    registry = _registry()
    # A rogue python plugin can never pass certification (untrusted in-process).
    bad = _untrusted_manifest()
    registry._plugins[bad.id] = bad
    registry._install_state[bad.id] = PluginInstallState.REJECTED
    report = registry.certification.certify(bad)
    assert report.certified is False
    # Even if manually registered, its capability must not resolve.
    with pytest.raises(CapabilityNotFound):
        registry.resolver().resolve("security.rogue-capability")


def test_invariant_009_rejected_never_enableable():
    registry = _registry()
    bad = _untrusted_manifest()
    registry._plugins[bad.id] = bad
    registry._install_state[bad.id] = PluginInstallState.REJECTED
    assert not is_executable(PluginInstallState.REJECTED)
    with pytest.raises(PluginNotFound):
        registry.enable(bad.id)


# --- INVARIANT-003: untrusted never runs in-process python -------------------


def test_invariant_003_untrusted_python_blocked():
    runtime = _runtime()
    execution = runtime.execute(_untrusted_manifest(), "example.com")
    assert execution.state == ExecutionState.BLOCKED
    assert "untrusted" in execution.error.lower()


# --- INVARIANT-004: scope enforcement, including redirects -------------------


def test_invariant_004_out_of_scope_blocked():
    runtime = _runtime()
    execution = runtime.execute(runtime.registry.get("discovery.dns-enum"), "evil.org")
    assert execution.state == ExecutionState.BLOCKED
    assert execution.error_code == "E_SCOPE_DENIED"


def test_invariant_004_redirect_validated_independently():
    runtime = _runtime()
    # Authorized origin URL does NOT grant authority to its redirect target.
    with pytest.raises(AuthorizationError):
        runtime._redirect_validator("http://evil.org")
    assert runtime._redirect_validator("http://example.com") == "example.com"


# --- INVARIANT-005: plans are immutable; execution never re-resolves ---------


def test_invariant_005_plan_frozen_against_policy_change():
    registry = _registry()
    runtime = _runtime(registry=registry)  # permissive policy
    engine = runtime.planning_engine(registry)
    plan = engine.plan(["dns.discovery"], "example.com")
    assert plan.state == PlanState.PLANNED
    # Policy changes AFTER planning must not affect execution (snapshot governs).
    runtime.policy = PolicyEngine(Policy(deny_plugins=["discovery.dns-enum"]))
    executions = runtime.execute_plan(plan, approved=True)
    assert all(e.state == ExecutionState.COMPLETED for e in executions)


def test_invariant_005_plan_requires_approval_before_execution():
    registry = _registry()
    # dns-enum is informational risk by default -> force approval for it.
    policy = PolicyEngine(Policy(require_approval=["informational"]))
    runtime = _runtime(registry=registry, policy=policy)
    engine = runtime.planning_engine(registry)
    plan = engine.plan(["dns.discovery"], "example.com")
    assert plan.requires_approval()
    assert plan.state == PlanState.AWAITING_APPROVAL
    with pytest.raises(PolicyDenied):
        runtime.execute_plan(plan, approved=False)


# --- INVARIANT-006: secrets never reach plugin env/output ---------------------


def test_invariant_006_secrets_scrubbed_from_env():
    from pentest.sdk.adapters import sanitize_env

    env = {"AWS_SECRET_ACCESS_KEY": "leak", "PENTEST_SECRET_FOO": "keep", "PATH": "/bin"}
    clean = sanitize_env(env)
    assert "AWS_SECRET_ACCESS_KEY" not in clean
    assert clean["PENTEST_SECRET_FOO"] == "keep"


# --- INVARIANT-007: evidence is immutable and content-hashed -----------------


def test_invariant_007_evidence_hash_is_deterministic():
    from pentest.models.artifacts import Evidence, hash_content

    a = Evidence(
        id="evd_1",
        asset="example.com",
        kind="dns.record",
        data={"type": "A", "value": "1.2.3.4"},
        plugin_id="discovery.dns-enum",
    )
    b = Evidence(
        id="evd_1",
        asset="example.com",
        kind="dns.record",
        data={"type": "A", "value": "1.2.3.4"},
        plugin_id="discovery.dns-enum",
    )
    assert a.content_hash == b.content_hash
    assert a.content_hash == hash_content({"asset": a.asset, "kind": a.kind, "data": a.data})


# --- INVARIANT-008: execution state machine is monotonic ----------------------


def test_invariant_008_state_machine_rejects_skipping():
    machine = StateMachine()
    machine.transition(ExecutionState.VALIDATING)
    with pytest.raises(InvalidTransition):
        machine.transition(ExecutionState.RUNNING)  # skips PLANNING


def test_invariant_008_terminal_states_are_final():
    machine = StateMachine()
    machine.force(ExecutionState.BLOCKED)
    assert not machine.can(ExecutionState.COMPLETED)


# --- INVARIANT-010: provider resolution is deterministic ----------------------


def test_invariant_010_resolution_is_deterministic():
    registry = _registry()
    first = registry.resolver().resolve("http.probe")
    second = registry.resolver().resolve("http.probe")
    assert first.id == second.id == "discovery.http-probe"


def test_invariant_010_tiebreak_prefers_higher_priority():
    from pentest.core.capability_resolver import CapabilityResolver
    from pentest.core.capability_registry import CapabilityRegistry

    caps = CapabilityRegistry()
    low = PluginManifest(
        id="a.provider", name="A", version="1.0.0",
        capabilities=["x"], api=API(min="1.0", max="1.x"), priority=1,
    )
    high = PluginManifest(
        id="b.provider", name="B", version="1.0.0",
        capabilities=["x"], api=API(min="1.0", max="1.x"), priority=10,
    )
    low.enabled = True
    high.enabled = True
    caps.register(low)
    caps.register(high)
    resolver = CapabilityResolver(caps, availability=lambda m: True)
    assert resolver.resolve("x").id == "b.provider"
    assert resolver.resolve("x").id == resolver.resolve("x").id


# --- INVARIANT-011: isolation is a framework decision, not a manifest claim ----


def test_invariant_011_manifest_cannot_choose_in_process_when_untrusted():
    assert not isolation_allowed(TrustLevel.UNTRUSTED, Isolation.IN_PROCESS)
    assert not isolation_allowed(TrustLevel.COMMUNITY, Isolation.IN_PROCESS)
    assert not isolation_allowed(TrustLevel.VERIFIED, Isolation.IN_PROCESS)
    assert isolation_allowed(TrustLevel.LOCAL, Isolation.IN_PROCESS)
    assert isolation_allowed(TrustLevel.OFFICIAL, Isolation.IN_PROCESS)
    assert isolation_allowed(TrustLevel.UNTRUSTED, Isolation.PROCESS)


def test_invariant_011_certification_rejects_in_process_for_verified():
    registry = _registry()
    manifest = PluginManifest(
        id="security.verified-rogue", name="Rogue", version="1.0.0",
        capabilities=["security.rogue-capability"],
        api=API(min="1.0", max="1.x"), runtime_type="python",
        trust=TrustLevel.VERIFIED, isolation=Isolation.IN_PROCESS,
    )
    # The registry pins VERIFIED; an unasserted plugin would default to LOCAL.
    registry.trust.assert_trust(manifest.id, TrustLevel.VERIFIED)
    report = registry.certification.certify(manifest)
    assert report.certified is False
    assert any(c.name == "security" and c.status == "fail" for c in report.checks)


def test_invariant_011_runtime_blocks_in_process_for_verified():
    runtime = _runtime()
    manifest = PluginManifest(
        id="security.verified-rogue", name="Rogue", version="1.0.0",
        capabilities=["security.rogue-capability"],
        api=API(min="1.0", max="1.x"), runtime_type="python",
        trust=TrustLevel.VERIFIED, isolation=Isolation.IN_PROCESS,
    )
    execution = runtime.execute(manifest, "example.com")
    assert execution.state == ExecutionState.BLOCKED
    assert "isolation" in execution.error.lower()


# --- INVARIANT-012: capability versioning cannot silently change a binding ------


def test_invariant_012_capability_version_constraint_enforced():
    registry = _registry()
    resolver = registry.resolver()
    resolved = resolver.resolve("dns.discovery@1.x")
    assert resolved.id == "discovery.dns-enum"
    with pytest.raises(CapabilityNotFound):
        resolver.resolve("dns.discovery@9.x")


def test_invariant_012_versioned_capability_in_plan():
    registry = _registry()
    runtime = _runtime(registry=registry)
    plan = runtime.planning_engine(registry).plan(
        ["dns.discovery@1.x", "http.probe@1.x"], "example.com"
    )
    assert plan.capability_bindings()[0]["capability"] == "dns.discovery@1.x"
    assert plan.risk_level().value == "informational"


# --- INVARIANT-013: plan binding digest is immutable across approval/execution --


def test_invariant_013_binding_digest_survives_approval_and_execution():
    runtime = _runtime()
    plan = runtime.planning_engine(runtime.registry).plan(["dns.discovery"], "example.com")
    digest_before = plan.binding_digest()
    assert plan.plan_digest == digest_before
    plan.approve()
    assert plan.binding_digest() == digest_before
    runtime.execute_plan(plan, approved=True)
    assert plan.binding_digest() == digest_before


def test_invariant_013_tampered_plan_refused():
    runtime = _runtime()
    plan = runtime.planning_engine(runtime.registry).plan(["dns.discovery"], "example.com")
    plan.plan_digest = plan.binding_digest()
    other = runtime.registry.get("discovery.http-probe")
    plan.steps[0].plugin = other  # attacker swaps the provider after planning
    with pytest.raises(PolicyDenied):
        runtime.execute_plan(plan, approved=True)


def test_invariant_013_expired_plan_refused():
    runtime = _runtime()
    plan = runtime.planning_engine(runtime.registry).plan(["dns.discovery"], "example.com")
    plan.mark_expired()
    with pytest.raises(PolicyDenied):
        runtime.execute_plan(plan, approved=True)


# --- INVARIANT-014: observed targets are scope-evaluated independently ---------


def test_invariant_014_observed_targets_evaluated_against_scope():
    from pentest.models.observed import ObservedTarget

    runtime = _runtime()
    validator = runtime._observed_validator
    allowed = ObservedTarget.evaluate("cdn.example.com", "cdn", validator)
    assert allowed.disposition == "allowed"
    blocked = ObservedTarget.evaluate("evil.org", "redirect", validator)
    assert blocked.disposition == "blocked"
    assert "not within the authorized scope" in blocked.reason


def test_invariant_014_observed_target_blocked_does_not_crash_plugin():
    runtime = _runtime()
    ctx = _runtime_context(runtime)
    observed = ctx.record_observed_target("evil.org", source="dns.record")
    assert observed.disposition == "blocked"
    assert any(e.type == "target.blocked" for e in runtime.event_bus.history())


def _runtime_context(runtime):
    from pentest.sdk.context import PluginContext

    return PluginContext(
        target="example.com",
        event_bus=runtime.event_bus,
        plugin_id="test.plugin",
        execution_id="exec_1",
        assessment_id="asmt_1",
        trace_id="trc_1",
        redirect_validator=runtime._redirect_validator,
        target_validator=runtime._observed_validator,
    )


# --- INVARIANT-015: plugins cannot create findings ------------------------------


def test_invariant_015_sdk_has_no_finding_api():
    from pentest.sdk.context import PluginContext

    assert hasattr(PluginContext, "record_evidence")
    assert hasattr(PluginContext, "record_artifact")
    assert not hasattr(PluginContext, "create_finding")
    assert not hasattr(PluginContext, "record_finding")
