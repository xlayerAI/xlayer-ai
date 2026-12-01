from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from ..schemas.v1 import VersionedEvent


class ProjectionEventKind(StrEnum):
    MISSION_CREATED = "mission.created"
    MISSION_STATUS_CHANGED = "mission.status_changed"
    GRAPH_REVISED = "graph.revised"
    SOLVER_SPAWNED = "solver.spawned"
    SOLVER_RETIRED = "solver.retired"
    MICROVM_ATTACHED = "microvm.attached"
    MICROVM_DETACHED = "microvm.detached"
    BROWSER_ATTACHED = "browser.attached"
    BROWSER_DETACHED = "browser.detached"
    MODEL_ASSIGNED = "model.assigned"
    BUDGET_SET = "budget.set"
    BUDGET_CONSUMED = "budget.consumed"
    HYPOTHESIS_OPENED = "hypothesis.opened"
    HYPOTHESIS_RESOLVED = "hypothesis.resolved"
    VALIDATION_REQUESTED = "validation.requested"
    VALIDATION_COMPLETED = "validation.completed"


class ProjectionStateError(ValueError):
    """An event cannot be applied to the current mission state."""


@dataclass(slots=True)
class MissionProjection:
    mission_id: str
    engagement_id: str
    status: str = "created"
    sequence: int = 0
    asset_graph_revision: int = 0
    exploration_graph_revision: int = 0
    active_solver_ids: set[str] = field(default_factory=set)
    microvm_leases: set[str] = field(default_factory=set)
    browser_contexts: set[str] = field(default_factory=set)
    model_assignments: dict[str, str] = field(default_factory=dict)
    remaining_budgets: dict[str, int] = field(default_factory=dict)
    unresolved_hypotheses: set[str] = field(default_factory=set)
    validation_queue: set[str] = field(default_factory=set)

    def to_state(self) -> dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "engagement_id": self.engagement_id,
            "status": self.status,
            "sequence": self.sequence,
            "asset_graph_revision": self.asset_graph_revision,
            "exploration_graph_revision": self.exploration_graph_revision,
            "active_solver_ids": sorted(self.active_solver_ids),
            "microvm_leases": sorted(self.microvm_leases),
            "browser_contexts": sorted(self.browser_contexts),
            "model_assignments": dict(sorted(self.model_assignments.items())),
            "remaining_budgets": dict(sorted(self.remaining_budgets.items())),
            "unresolved_hypotheses": sorted(self.unresolved_hypotheses),
            "validation_queue": sorted(self.validation_queue),
        }

    @classmethod
    def from_state(cls, state: dict[str, Any]) -> MissionProjection:
        return cls(
            mission_id=str(state["mission_id"]),
            engagement_id=str(state["engagement_id"]),
            status=str(state["status"]),
            sequence=int(state["sequence"]),
            asset_graph_revision=int(state.get("asset_graph_revision", 0)),
            exploration_graph_revision=int(state.get("exploration_graph_revision", 0)),
            active_solver_ids=set(map(str, state.get("active_solver_ids", ()))),
            microvm_leases=set(map(str, state.get("microvm_leases", ()))),
            browser_contexts=set(map(str, state.get("browser_contexts", ()))),
            model_assignments={
                str(key): str(value) for key, value in state.get("model_assignments", {}).items()
            },
            remaining_budgets={
                str(key): int(value)
                for key, value in state.get("remaining_budgets", {}).items()
            },
            unresolved_hypotheses=set(map(str, state.get("unresolved_hypotheses", ()))),
            validation_queue=set(map(str, state.get("validation_queue", ()))),
        )


class MissionReducer:
    """Pure deterministic reducer from ordered mission events to a projection."""

    def apply(
        self,
        projection: MissionProjection | None,
        event: VersionedEvent,
        sequence: int,
    ) -> MissionProjection:
        if sequence < 1:
            raise ProjectionStateError("event sequence must be positive")
        if projection is not None:
            if event.mission_id != projection.mission_id:
                raise ProjectionStateError("event mission does not match projection")
            if sequence != projection.sequence + 1:
                expected = projection.sequence + 1
                raise ProjectionStateError(
                    f"non-contiguous event sequence: expected {expected}, got {sequence}"
                )

        try:
            kind = ProjectionEventKind(event.kind)
        except ValueError as exc:
            raise ProjectionStateError(f"unsupported projection event kind: {event.kind}") from exc

        if kind is ProjectionEventKind.MISSION_CREATED:
            if projection is not None:
                raise ProjectionStateError("mission has already been created")
            engagement_id = self._required_string(event.payload, "engagement_id")
            projection = MissionProjection(event.mission_id, engagement_id)
        elif projection is None:
            raise ProjectionStateError("first mission event must be mission.created")
        elif kind is ProjectionEventKind.MISSION_STATUS_CHANGED:
            projection.status = self._required_string(event.payload, "status")
        elif kind is ProjectionEventKind.GRAPH_REVISED:
            asset = int(event.payload["asset"])
            exploration = int(event.payload["exploration"])
            if asset < projection.asset_graph_revision:
                raise ProjectionStateError("asset graph revision cannot move backwards")
            if exploration < projection.exploration_graph_revision:
                raise ProjectionStateError("exploration graph revision cannot move backwards")
            projection.asset_graph_revision = asset
            projection.exploration_graph_revision = exploration
        elif kind is ProjectionEventKind.SOLVER_SPAWNED:
            projection.active_solver_ids.add(self._required_string(event.payload, "solver_id"))
        elif kind is ProjectionEventKind.SOLVER_RETIRED:
            projection.active_solver_ids.discard(self._required_string(event.payload, "solver_id"))
        elif kind is ProjectionEventKind.MICROVM_ATTACHED:
            projection.microvm_leases.add(self._required_string(event.payload, "lease_id"))
        elif kind is ProjectionEventKind.MICROVM_DETACHED:
            projection.microvm_leases.discard(self._required_string(event.payload, "lease_id"))
        elif kind is ProjectionEventKind.BROWSER_ATTACHED:
            projection.browser_contexts.add(self._required_string(event.payload, "context_id"))
        elif kind is ProjectionEventKind.BROWSER_DETACHED:
            projection.browser_contexts.discard(self._required_string(event.payload, "context_id"))
        elif kind is ProjectionEventKind.MODEL_ASSIGNED:
            role = self._required_string(event.payload, "role")
            projection.model_assignments[role] = self._required_string(event.payload, "model_id")
        elif kind is ProjectionEventKind.BUDGET_SET:
            name = self._required_string(event.payload, "name")
            remaining = int(event.payload["remaining"])
            if remaining < 0:
                raise ProjectionStateError("remaining budget cannot be negative")
            projection.remaining_budgets[name] = remaining
        elif kind is ProjectionEventKind.BUDGET_CONSUMED:
            name = self._required_string(event.payload, "name")
            amount = int(event.payload["amount"])
            if amount < 1:
                raise ProjectionStateError("consumed budget amount must be positive")
            current = projection.remaining_budgets.get(name)
            if current is None or amount > current:
                raise ProjectionStateError(f"budget {name!r} is exhausted or missing")
            projection.remaining_budgets[name] = current - amount
        elif kind is ProjectionEventKind.HYPOTHESIS_OPENED:
            projection.unresolved_hypotheses.add(
                self._required_string(event.payload, "hypothesis_id")
            )
        elif kind is ProjectionEventKind.HYPOTHESIS_RESOLVED:
            projection.unresolved_hypotheses.discard(
                self._required_string(event.payload, "hypothesis_id")
            )
        elif kind is ProjectionEventKind.VALIDATION_REQUESTED:
            projection.validation_queue.add(self._required_string(event.payload, "candidate_id"))
        elif kind is ProjectionEventKind.VALIDATION_COMPLETED:
            projection.validation_queue.discard(
                self._required_string(event.payload, "candidate_id")
            )

        projection.sequence = sequence
        return projection

    @staticmethod
    def _required_string(payload: object, name: str) -> str:
        if not isinstance(payload, dict) and not hasattr(payload, "get"):
            raise ProjectionStateError("event payload must be an object")
        value = payload.get(name)  # type: ignore[union-attr]
        if not isinstance(value, str) or not value.strip():
            raise ProjectionStateError(f"event payload requires non-empty {name!r}")
        return value
