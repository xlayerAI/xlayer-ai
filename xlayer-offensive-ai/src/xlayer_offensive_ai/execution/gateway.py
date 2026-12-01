from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from ..authorization import (
    CapabilityClaims,
    CapabilityTokenError,
    CapabilityTokenIssuer,
    scope_policy_fingerprint,
)
from ..domain import ScopePolicy, Target
from ..scheduler import BudgetExceededError, BudgetLedger, LeaseRegistry, LeaseState
from ..schemas import CommandEnvelope
from ..scope import ScopeEngine


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    command: CommandEnvelope
    task_id: str
    target: Target
    capability_token: str
    lease_id: str
    lease_owner_id: str
    budget_reservation: Mapping[str, int]


@dataclass(frozen=True, slots=True)
class ExecutionAuthorization:
    allowed: bool
    reason: str
    token_id: str | None = None


class ExecutionGateway:
    """Authorizes dispatch only after every deterministic control invariant passes."""

    def __init__(
        self,
        policy: ScopePolicy,
        token_issuer: CapabilityTokenIssuer,
        leases: LeaseRegistry,
        budgets: BudgetLedger,
        graph_revision: Callable[[], int],
    ) -> None:
        self.policy = policy
        self.scope = ScopeEngine(policy)
        self.token_issuer = token_issuer
        self.leases = leases
        self.budgets = budgets
        self.graph_revision = graph_revision

    def authorize(
        self,
        request: ExecutionRequest,
        *,
        resolve_dns: bool = True,
        now: datetime | None = None,
    ) -> ExecutionAuthorization:
        now = (now or datetime.now(UTC)).astimezone(UTC)
        try:
            claims = self.token_issuer.verify(request.capability_token, now=now)
        except CapabilityTokenError as exc:
            return ExecutionAuthorization(False, str(exc))

        denial = self._validate_claims(request, claims)
        if denial is not None:
            return ExecutionAuthorization(False, denial, claims.token_id)

        scope_decision = self.scope.evaluate(request.target, resolve_dns=resolve_dns)
        if not scope_decision.allowed:
            return ExecutionAuthorization(False, scope_decision.reason, claims.token_id)

        self.leases.expire(now=now)
        try:
            lease = self.leases.get(request.lease_id)
        except KeyError:
            return ExecutionAuthorization(False, "task lease does not exist", claims.token_id)
        if (
            lease.state is not LeaseState.ACTIVE
            or lease.task_id != request.task_id
            or lease.owner_id != request.lease_owner_id
        ):
            return ExecutionAuthorization(
                False,
                "task lease is inactive or mismatched",
                claims.token_id,
            )

        expected = request.command.expected_graph_revision
        if expected is not None and expected != self.graph_revision():
            return ExecutionAuthorization(False, "graph revision is stale", claims.token_id)

        try:
            self.budgets.reserve(request.task_id, request.budget_reservation)
        except (BudgetExceededError, KeyError, ValueError) as exc:
            return ExecutionAuthorization(False, str(exc), claims.token_id)
        return ExecutionAuthorization(True, "execution invariants satisfied", claims.token_id)

    def _validate_claims(
        self,
        request: ExecutionRequest,
        claims: CapabilityClaims,
    ) -> str | None:
        if claims.mission_id != request.command.mission_id:
            return "capability token mission does not match command"
        if claims.task_id != request.task_id:
            return "capability token task does not match request"
        if request.command.capability not in claims.capabilities:
            return "capability token does not grant the requested capability"
        if claims.scope_policy_fingerprint != scope_policy_fingerprint(self.policy):
            return "capability token was issued for a different scope policy"
        return None
