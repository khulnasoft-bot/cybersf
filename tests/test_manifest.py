import pytest

from pentest.errors import ManifestError
from pentest.models.manifest import PluginManifest


def test_manifest_parses_valid():
    raw = {
        "id": "security.nmap",
        "name": "Nmap",
        "version": "1.0.0",
        "category": "discovery",
        "capabilities": ["host.discovery", "port.enumeration"],
        "runtime": {"type": "process"},
        "requires": {"binaries": ["nmap"]},
        "permissions": {"network": "scoped"},
        "safety": {"requires_authorized_scope": True},
    }
    manifest = PluginManifest.from_yaml(raw)
    assert manifest.id == "security.nmap"
    assert manifest.runtime_type == "process"
    assert manifest.requires_binaries == ["nmap"]
    assert manifest.requires_authorized_scope is True


def test_manifest_requires_id():
    with pytest.raises(ManifestError):
        PluginManifest.from_yaml({"name": "x", "version": "1", "capabilities": ["a.b"]})


def test_manifest_requires_capabilities():
    with pytest.raises(ManifestError):
        PluginManifest.from_yaml({"id": "x.y", "name": "x", "version": "1", "capabilities": []})


def test_manifest_rejects_unknown_runtime():
    with pytest.raises(ManifestError):
        PluginManifest.from_yaml(
            {"id": "x.y", "name": "x", "version": "1", "capabilities": ["a.b"],
             "runtime": {"type": "quantum"}}
        )


def test_manifest_parses_isolation_and_permissions():
    raw = {
        "id": "x.y", "name": "x", "version": "1",
        "capabilities": ["dns.discovery"],
        "runtime": {"type": "python", "isolation": "process"},
        "permissions": {"process": {"spawn": True}, "secrets": ["github/token"]},
    }
    manifest = PluginManifest.from_yaml(raw)
    assert manifest.isolation.value == "process"
    assert manifest.permissions.process_spawn is True
    assert manifest.permissions.secrets == ["github/token"]


def test_manifest_rejects_unknown_isolation():
    with pytest.raises(ManifestError):
        PluginManifest.from_yaml(
            {"id": "x.y", "name": "x", "version": "1", "capabilities": ["a.b"],
             "runtime": {"type": "python", "isolation": "microkernel"}}
        )


def test_manifest_parses_object_risk():
    manifest = PluginManifest.from_yaml(
        {"id": "x.y", "name": "x", "version": "1", "capabilities": ["a.b"],
         "risk": {"level": "medium"}}
    )
    assert manifest.risk.value == "medium"


def test_manifest_parses_capability_refs_with_versions_and_risk():
    raw = {
        "id": "x.y", "name": "x", "version": "1",
        "capabilities": [
            "dns.discovery",
            {"id": "credential.audit", "version": "2.1", "risk": "high"},
        ],
        "risk": "informational",
    }
    manifest = PluginManifest.from_yaml(raw)
    assert manifest.capabilities == ["dns.discovery", "credential.audit"]
    assert manifest.provides["dns.discovery"] == "1.0"
    assert manifest.provides["credential.audit"] == "2.1"
    assert manifest.risk_for_capability("credential.audit").value == "high"
    assert manifest.risk_for_capability("dns.discovery").value == "informational"
