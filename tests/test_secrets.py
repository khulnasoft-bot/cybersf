import pytest

from pentest.contracts.errors import SecretNotFound
from pentest.secrets.provider import (
    EnvSecretProvider,
    SecretResolver,
    StaticSecretProvider,
)


def test_static_provider():
    resolver = SecretResolver()
    resolver.register(StaticSecretProvider({"github/token": "ghp_abc"}))
    assert resolver.resolve("secret://static/github/token") == "ghp_abc"


def test_env_provider_prefix(monkeypatch):
    monkeypatch.setenv("PENTEST_SECRET_GITHUB_TOKEN", "envval")
    resolver = SecretResolver()
    resolver.register(EnvSecretProvider(prefix="PENTEST_SECRET_"))
    assert resolver.resolve("secret://env/github-token") == "envval"


def test_missing_secret_error_contract():
    resolver = SecretResolver()
    resolver.register(StaticSecretProvider({}))
    with pytest.raises(SecretNotFound) as exc:
        resolver.resolve("secret://static/nope")
    assert exc.value.code.value == "E_SECRET_NOT_FOUND"


def test_non_secret_reference_rejected():
    resolver = SecretResolver()
    with pytest.raises(SecretNotFound):
        resolver.resolve("plain-credential")


def test_unknown_provider():
    resolver = SecretResolver()
    with pytest.raises(SecretNotFound):
        resolver.resolve("secret://missing/name")


def test_plugins_resolve_secrets_via_context():
    resolver = SecretResolver()
    resolver.register(StaticSecretProvider({"api/key": "k123"}))
    ctx = pytest.importorskip("pentest.sdk.context").PluginContext(
        target="example.com", secrets=resolver
    )
    assert ctx.secret("secret://static/api/key") == "k123"
