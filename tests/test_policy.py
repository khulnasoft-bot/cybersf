import pytest

from pentest.contracts.errors import PolicyDenied, UntrustedPlugin
from pentest.models.manifest import PluginManifest, TrustLevel
from pentest.policy.engine import PolicyEngine
from pentest.policy.models import Policy


def _plugin(plugin_id="security.exploit", trust=TrustLevel.LOCAL, capabilities=None):
    return PluginManifest(
        id=plugin_id,
        name=plugin_id,
        version="1.0.0",
        capabilities=capabilities or ["exploitation.remote"],
        trust=trust,
    )


def test_deny_capability():
    policy = Policy.from_dict({"capabilities": {"deny": ["exploitation.*"]}})
    engine = PolicyEngine(policy)
    engine.check_capability("dns.discovery")  # fine
    with pytest.raises(PolicyDenied) as exc:
        engine.check_capability("exploitation.remote")
    assert exc.value.code.value == "E_POLICY_DENIED"


def test_allowlist_blocks_unlisted():
    policy = Policy.from_dict({"capabilities": {"allow": ["dns.discovery", "http.probe"]}})
    engine = PolicyEngine(policy)
    engine.check_capability("dns.discovery")
    with pytest.raises(PolicyDenied):
        engine.check_capability("port.enumeration")


def test_deny_plugin_id():
    policy = Policy.from_dict({"plugins": {"deny": ["network.port-scan"]}})
    engine = PolicyEngine(policy)
    with pytest.raises(PolicyDenied):
        engine.check_plugin(_plugin("network.port-scan"))


def test_untrusted_plugin_denied():
    policy = Policy.from_dict({"deny_trust": ["untrusted", "community"]})
    engine = PolicyEngine(policy)
    engine.check_plugin(_plugin("a.b", trust=TrustLevel.LOCAL))
    with pytest.raises(UntrustedPlugin) as exc:
        engine.check_plugin(_plugin("a.b", trust=TrustLevel.UNTRUSTED))
    assert exc.value.code.value == "E_UNTRUSTED_PLUGIN"


def test_plan_gating_raises_on_first_denial():
    policy = Policy.from_dict({"capabilities": {"deny": ["vulnerability.assessment"]}})
    engine = PolicyEngine(policy)
    with pytest.raises(PolicyDenied):
        engine.check_plan(["dns.discovery", "vulnerability.assessment", "http.probe"])


def test_capability_version_ref_is_policy_checked_by_id():
    policy = Policy.from_dict({"capabilities": {"deny": ["exploitation.*"]}})
    engine = PolicyEngine(policy)
    with pytest.raises(PolicyDenied):
        engine.check_capability("exploitation.remote@2.x")
    engine.check_capability("dns.discovery@1.x")


def test_deny_permissions_rejects_plugin():
    from pentest.models.permissions import Permissions

    plugin = _plugin()
    plugin.permissions = Permissions(process_spawn=True)
    policy = Policy.from_dict({"permissions": {"deny": ["process.spawn"]}})
    engine = PolicyEngine(policy)
    with pytest.raises(PolicyDenied):
        engine.check_plugin(plugin)
    # A plugin not requesting the denied permission passes.
    plugin.permissions = Permissions(process_spawn=False)
    engine.check_plugin(plugin)
