import sys
from pathlib import Path

import pytest

from pentest.contracts.errors import CapabilityNotFound, DependencyMissing, ExecutionTimeout
from pentest.contracts.versions import API, FRAMEWORK_API, check_api_compat
from pentest.core.event_bus import EventBus
from pentest.core.registry import PluginRegistry
from pentest.models.manifest import PluginManifest
from pentest.models.scope import Scope
from pentest.core.runtime import Runtime
from pentest.sdk.adapters import ProcessAdapter, sanitize_env

REPO = Path(__file__).resolve().parents[1]
PLUGINS = REPO / "plugins"


def test_api_compat_matrix():
    assert API(min="1.0", max="2.x").compatible_with(FRAMEWORK_API)
    assert API(min="1.0", max="1.0").compatible_with("1.0")
    assert not API(min="2.0", max="3.x").compatible_with("1.0")
    assert not API(min="0.5", max="0.9").compatible_with("1.0")


def test_api_check_raises():
    from pentest.contracts.errors import ApiIncompatible

    with pytest.raises(ApiIncompatible):
        check_api_compat("x.y", API(min="9.0", max="10.x"))


def _runtime_for_capability(scope_domains=("example.com",)):
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    runtime = Runtime(
        registry,
        scope=Scope.from_dict({"allowed_domains": list(scope_domains)}),
        event_bus=EventBus(),
    )
    return runtime


def test_deterministic_provider_resolution():
    runtime = _runtime_for_capability()
    first = runtime.registry.resolve("http.probe")
    second = runtime.registry.resolve("http.probe")
    assert first.id == second.id == "discovery.http-probe"


def test_missing_capability_error_code():
    runtime = _runtime_for_capability()
    with pytest.raises(CapabilityNotFound) as exc:
        runtime.registry.resolve("no.such.capability")
    assert exc.value.code.value == "E_CAPABILITY_NOT_FOUND"


def test_api_incompatible_provider_is_skipped():
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    # Register a competing provider with an incompatible API range.
    bad = PluginManifest(
        id="security.broken-scanner",
        name="Broken",
        version="1.0.0",
        capabilities=["port.enumeration"],
        api=API(min="9.0", max="10.x"),
        runtime_type="python",
    )
    registry._plugins[bad.id] = bad
    registry.capabilities.register(bad)
    # The only other provider for port.enumeration is the nmap process plugin,
    # which is unavailable (no binary) -> resolution must fail cleanly.
    with pytest.raises(CapabilityNotFound):
        registry.resolver().resolve("port.enumeration")


def test_missing_binary_reported_as_dependency():
    from pentest.contracts.errors import PluginNotFound

    registry = PluginRegistry()
    registry.discover(PLUGINS)
    plugin = registry.get("network.port-scan")
    status = registry.check_dependencies(plugin.id)
    assert status.get("nmap") == "missing"


def test_process_adapter_env_scrubbing(tmp_path):
    script = tmp_path / "env_probe.py"
    script.write_text("import os, json\nprint(json.dumps(sorted(os.environ.keys())))\n")
    env = {
        "PATH": "/usr/bin:/bin",
        "PENTEST_SAFE": "1",
        "AWS_SECRET_ACCESS_KEY": "leakme",
        "GITHUB_TOKEN": "leakme",
    }
    adapter = ProcessAdapter(sys.executable, timeout=5, env=env)
    result = adapter.run(str(script), {})
    assert "AWS_SECRET_ACCESS_KEY" not in result.stdout
    assert "GITHUB_TOKEN" not in result.stdout
    assert "PENTEST_SAFE" in result.stdout
    assert "leakme" not in result.stdout


def test_process_adapter_timeout():
    from pentest.sdk.adapters import ProcessAdapter

    adapter = ProcessAdapter(sys.executable, timeout=0.3, cwd="/tmp")
    with pytest.raises(ExecutionTimeout):
        adapter.run("-c 'import time; time.sleep(30)'", {})


def test_sanitize_env_keeps_framework_prefix():
    env = {"AWS_ACCESS_KEY_ID": "x", "PENTEST_SECRET_FOO": "y", "PATH": "/bin"}
    clean = sanitize_env(env)
    assert "AWS_ACCESS_KEY_ID" not in clean
    assert clean.get("PENTEST_SECRET_FOO") == "y"
