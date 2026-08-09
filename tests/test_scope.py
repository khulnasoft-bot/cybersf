import pytest

from pentest.errors import AuthorizationError
from pentest.models.scope import Scope, ScopeValidator


def _scope(**kwargs) -> Scope:
    return Scope.from_dict(kwargs)


def test_domain_in_scope():
    scope = _scope(allowed_domains=["example.com"])
    assert scope.allows("example.com") is True
    assert scope.allows("sub.example.com") is True
    assert scope.allows("example.org") is False


def test_wildcard_domain():
    scope = _scope(allowed_domains=["*.example.com"])
    assert scope.allows("api.example.com") is True
    assert scope.allows("example.com") is False


def test_network_scope():
    scope = _scope(allowed_networks=["10.0.0.0/24"])
    assert scope.allows("10.0.0.5") is True
    assert scope.allows("10.0.1.5") is False


def test_exclusion_wins():
    scope = _scope(allowed_domains=["example.com"], excluded=["admin.example.com"])
    assert scope.allows("admin.example.com") is False
    assert scope.allows("api.example.com") is True


def test_validator_rejects_out_of_scope():
    validator = ScopeValidator(_scope(allowed_domains=["example.com"]))
    with pytest.raises(AuthorizationError):
        validator.validate("evil.org")
