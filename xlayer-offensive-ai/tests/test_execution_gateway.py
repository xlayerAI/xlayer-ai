from __future__ import annotations

from datetime import UTC, datetime, timedelta

from xlayer_offensive_ai.authorization import (
    CapabilityClaims,
    CapabilityTokenIssuer,
    scope_policy_fingerprint,
)
from xlayer_offensive_ai.domain import ScopePolicy, Target
from xlayer_offensive_ai.execution import ExecutionGateway, ExecutionRequest
from xlayer_offensive_ai.scheduler import BudgetLedger, LeaseRegistry
from xlayer_offensive_ai.schemas import CommandEnvelope


def policy() -> ScopePolicy:
    return ScopePolicy(
        name="local-lab",
        allowed_hosts=("127.0.0.1",),
        allowed_ports=(8000,),
        allowed_schemes=("http",),
        allow_private_networks=True,
        max_requests=10,
    )


def setup_gateway(
    now: datetime,
    *,
    graph_revision: int = 4,
) -> tuple[ExecutionGateway, CapabilityTokenIssuer, LeaseRegistry, BudgetLedger, str]:
    active_policy = policy()
    issuer = CapabilityTokenIssuer(b"x" * 32)
    leases = LeaseRegistry()
    budgets = BudgetLedger({"actions": 5, "requests": 10})
    lease = leases.acquire("task-1", "worker-1", ttl_seconds=60, now=now)
    gateway = ExecutionGateway(
        active_policy,
        issuer,
        leases,
        budgets,
        lambda: graph_revision,
    )
    return gateway, issuer, leases, budgets, lease.lease_id


def token(
    issuer: CapabilityTokenIssuer,
    now: datetime,
    *,
    capabilities: frozenset[str] = frozenset({"browser.observe"}),
    expires_in: int = 30,
) -> str:
    return issuer.issue(
        CapabilityClaims(
            mission_id="mission-1",
            task_id="task-1",
            capabilities=capabilities,
            scope_policy_fingerprint=scope_policy_fingerprint(policy()),
            issued_at=now - timedelta(seconds=60),
            expires_at=now + timedelta(seconds=expires_in),
        )
    )


def request(capability_token: str, lease_id: str, *, target: str) -> ExecutionRequest:
    return ExecutionRequest(
        command=CommandEnvelope(
            mission_id="mission-1",
            kind="browser.capture",
            capability="browser.observe",
            expected_graph_revision=4,
            idempotency_key="command-1",
        ),
        task_id="task-1",
        target=Target(target),
        capability_token=capability_token,
        lease_id=lease_id,
        lease_owner_id="worker-1",
        budget_reservation={"actions": 1, "requests": 2},
    )


def test_execution_gateway_authorizes_only_after_all_invariants_pass() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    gateway, issuer, _, budgets, lease_id = setup_gateway(now)
    decision = gateway.authorize(
        request(token(issuer, now), lease_id, target="http://127.0.0.1:8000"),
        resolve_dns=False,
        now=now,
    )

    assert decision.allowed
    assert decision.token_id
    assert budgets.remaining("actions") == 4
    assert budgets.remaining("requests") == 8


def test_execution_gateway_denies_out_of_scope_without_reserving_budget() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    gateway, issuer, _, budgets, lease_id = setup_gateway(now)
    decision = gateway.authorize(
        request(token(issuer, now), lease_id, target="http://example.com:8000"),
        resolve_dns=False,
        now=now,
    )

    assert not decision.allowed
    assert "not authorized" in decision.reason
    assert budgets.remaining("actions") == 5


def test_execution_gateway_denies_expired_or_missing_capability() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    gateway, issuer, _, budgets, lease_id = setup_gateway(now)
    expired = token(issuer, now, expires_in=-1)
    missing = token(issuer, now, capabilities=frozenset({"http.observe"}))

    expired_decision = gateway.authorize(
        request(expired, lease_id, target="http://127.0.0.1:8000"),
        resolve_dns=False,
        now=now,
    )
    missing_decision = gateway.authorize(
        request(missing, lease_id, target="http://127.0.0.1:8000"),
        resolve_dns=False,
        now=now,
    )

    assert not expired_decision.allowed
    assert "expired" in expired_decision.reason
    assert not missing_decision.allowed
    assert "does not grant" in missing_decision.reason
    assert budgets.remaining("actions") == 5


def test_execution_gateway_denies_stale_graph_revision() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    gateway, issuer, _, budgets, lease_id = setup_gateway(now, graph_revision=5)
    decision = gateway.authorize(
        request(token(issuer, now), lease_id, target="http://127.0.0.1:8000"),
        resolve_dns=False,
        now=now,
    )

    assert not decision.allowed
    assert decision.reason == "graph revision is stale"
    assert budgets.remaining("actions") == 5
