from pathlib import Path

from pentest.core.registry import PluginRegistry

REPO = Path(__file__).resolve().parents[1]
PLUGINS = REPO / "plugins"


def test_discover_finds_sample_plugins():
    registry = PluginRegistry()
    count = registry.discover(PLUGINS)
    assert count >= 3
    assert "discovery.dns-enum" in [p.id for p in registry.list()]
    assert "discovery.http-probe" in [p.id for p in registry.list()]


def test_capability_resolution():
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    providers = registry.capabilities.providers("dns.discovery")
    assert "discovery.dns-enum" in providers
    resolved = registry.resolve("http.probe")
    assert resolved.id == "discovery.http-probe"


def test_disable_removes_capability():
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    registry.disable("discovery.http-probe")
    assert registry.capabilities.providers("http.probe") == []
    registry.enable("discovery.http-probe")
    assert registry.capabilities.providers("http.probe") == ["discovery.http-probe"]


def test_validate_installed_plugins():
    registry = PluginRegistry()
    registry.discover(PLUGINS)
    for plugin in registry.list():
        assert registry.validate(plugin.id) == []


def test_unknown_plugin_raises():
    registry = PluginRegistry()
    try:
        registry.get("nope.not-real")
    except Exception as exc:
        from pentest.errors import NotFoundError

        assert isinstance(exc, NotFoundError)
    else:
        raise AssertionError("expected NotFoundError")
