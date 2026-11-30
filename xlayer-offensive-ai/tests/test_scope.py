from xlayer_offensive_ai.domain import ScopePolicy, Target
from xlayer_offensive_ai.scope import ScopeEngine


def policy(**overrides) -> ScopePolicy:
    values = {
        "name": "test",
        "allowed_hosts": ("example.com", "*.lab.example"),
        "allowed_ports": (443,),
        "allowed_schemes": ("https",),
        "allow_private_networks": False,
        "max_requests": 3,
    }
    values.update(overrides)
    return ScopePolicy(**values)


def test_allows_exact_host_without_network_in_plan_mode() -> None:
    decision = ScopeEngine(policy()).evaluate(Target("https://example.com"), resolve_dns=False)
    assert decision.allowed


def test_allows_explicit_wildcard_subdomain() -> None:
    decision = ScopeEngine(policy()).evaluate(
        Target("https://api.lab.example"), resolve_dns=False
    )
    assert decision.allowed


def test_wildcard_does_not_authorize_apex() -> None:
    decision = ScopeEngine(policy()).evaluate(Target("https://lab.example"), resolve_dns=False)
    assert not decision.allowed


def test_denies_host_outside_scope() -> None:
    decision = ScopeEngine(policy()).evaluate(Target("https://not-example.com"), resolve_dns=False)
    assert not decision.allowed
    assert "not authorized" in decision.reason


def test_denies_unlisted_port() -> None:
    decision = ScopeEngine(policy()).evaluate(
        Target("https://example.com:8443"), resolve_dns=False
    )
    assert not decision.allowed


def test_denies_private_address_by_default() -> None:
    restricted = policy(allowed_hosts=("127.0.0.1",), allowed_ports=(8000,))
    decision = ScopeEngine(restricted).evaluate(Target("https://127.0.0.1:8000"))
    assert not decision.allowed
    assert "non-public" in decision.reason


def test_allows_private_address_only_when_explicit() -> None:
    local = policy(
        allowed_hosts=("127.0.0.1",),
        allowed_ports=(8000,),
        allowed_schemes=("http",),
        allow_private_networks=True,
    )
    decision = ScopeEngine(local).evaluate(Target("http://127.0.0.1:8000"))
    assert decision.allowed
