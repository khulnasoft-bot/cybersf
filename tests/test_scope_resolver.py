from pentest.contracts.errors import AuthorizationError, InvalidTarget
from pentest.models.scope import Scope
from pentest.scope.dns import DnsResolver
from pentest.scope.resolver import ScopeResolver
from pentest.scope.targets import TargetKind, parse_target


class FakeDns(DnsResolver):
    def __init__(self, mapping):
        super().__init__(cache_ttl=60)
        self._mapping = mapping

    def _lookup(self, hostname):
        return list(self._mapping.get(hostname, []))


def _resolver(allowed_domains=None, allowed_networks=None, excluded=None, dns=None):
    scope = Scope.from_dict(
        {
            "allowed_domains": allowed_domains or [],
            "allowed_networks": allowed_networks or [],
            "excluded": excluded or [],
        }
    )
    return ScopeResolver(scope, dns=dns)


def test_parse_url_target():
    target = parse_target("https://app.example.com:8443/deep/path")
    assert target.kind == TargetKind.URL
    assert target.host == "app.example.com"
    assert target.port == 8443
    assert target.scheme == "https"


def test_parse_ipv6_target():
    target = parse_target("2001:db8::1")
    assert target.kind == TargetKind.IPV6
    assert target.host == "2001:db8::1"


def test_parse_cidr_and_bad_targets():
    assert parse_target("10.0.0.0/24").kind == TargetKind.CIDR
    for bad in ("", " ", "http://", "a b", "999.1.1.1"):
        try:
            parse_target(bad)
        except InvalidTarget:
            pass
        else:
            raise AssertionError(f"expected InvalidTarget for {bad!r}")


def test_domain_authorized_via_domain():
    resolver = _resolver(allowed_domains=["example.com"], dns=FakeDns({"example.com": ["93.184.216.34"]}))
    resolution = resolver.resolve("example.com")
    assert resolution.authorized_via == "domain"
    assert resolution.canonical.resolved_ips == ["93.184.216.34"]
    assert resolution.canonical.pinned is True


def test_ip_authorized_via_network():
    resolver = _resolver(allowed_networks=["10.0.0.0/24"])
    resolution = resolver.resolve("10.0.0.5")
    assert resolution.authorized_via == "ip"


def test_hostname_authorized_via_resolved_ip():
    resolver = _resolver(allowed_networks=["10.0.0.0/24"], dns=FakeDns({"db.internal": ["10.0.0.9"]}))
    resolution = resolver.resolve("db.internal")
    assert resolution.authorized_via == "network"


def test_out_of_scope_denied():
    resolver = _resolver(allowed_domains=["example.com"])
    try:
        resolver.resolve("evil.org")
    except AuthorizationError as exc:
        assert exc.code.value == "E_SCOPE_DENIED"
    else:
        raise AssertionError("expected AuthorizationError")


def test_partially_out_of_scope_resolution_denied():
    resolver = _resolver(allowed_networks=["10.0.0.0/24"], dns=FakeDns({"dual.internal": ["10.0.0.5", "11.0.0.5"]}))
    try:
        resolver.resolve("dual.internal")
    except AuthorizationError:
        pass
    else:
        raise AssertionError("expected AuthorizationError when any resolved IP is out of scope")


def test_wildcard_and_subdomain_matching():
    resolver = _resolver(allowed_domains=["*.example.com"])
    assert resolver.resolve("api.example.com").authorized_via == "domain"


def test_redirect_validated_independently():
    dns = FakeDns({"app.example.com": ["93.0.0.1"], "external.example.net": ["8.8.8.8"]})
    resolver = _resolver(allowed_domains=["example.com"], dns=dns)
    # allowed origin
    resolver.resolve("app.example.com")
    # same-scope redirect OK
    resolver.resolve_redirect("https://other.example.com/x")
    # out-of-scope redirect denied
    try:
        resolver.resolve_redirect("https://external.example.net/x")
    except AuthorizationError:
        pass
    else:
        raise AssertionError("expected out-of-scope redirect to be denied")


def test_rebinding_guard_detects_dns_change():
    class FlipDns(FakeDns):
        def __init__(self):
            super().__init__({})
            self.current = ["10.0.0.1"]

        def _lookup(self, hostname):
            return list(self.current)

    dns = FlipDns()
    resolver = _resolver(allowed_networks=["10.0.0.0/24"], dns=dns)
    canonical = resolver.pin("victim.internal")
    assert canonical.resolved_ips == ["10.0.0.1"]
    assert resolver.assert_stable(canonical) is True
    dns.current = ["203.0.113.7"]  # attacker changes DNS after pinning
    assert resolver.assert_stable(canonical) is False
