from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..schemas.v1 import VersionedEvent
from ..storage import AppendResult, SQLiteEventStore, SQLiteSnapshotStore
from .recovery import MissionRecovery
from .reducer import MissionProjection, MissionReducer, ProjectionEventKind


class PersistentCoordinatorRuntime:
    """Event-sourced mission state with idempotent writes and crash recovery."""

    def __init__(
        self,
        mission_id: str,
        event_store: SQLiteEventStore,
        snapshot_store: SQLiteSnapshotStore,
        *,
        snapshot_interval: int = 10,
    ) -> None:
        if not mission_id.strip():
            raise ValueError("mission_id cannot be empty")
        if snapshot_interval < 1:
            raise ValueError("snapshot_interval must be positive")
        self.mission_id = mission_id
        self.event_store = event_store
        self.snapshot_store = snapshot_store
        self.snapshot_interval = snapshot_interval
        self.reducer = MissionReducer()
        self.projection: MissionProjection | None = None

    def recover(self) -> MissionProjection | None:
        result = MissionRecovery(
            self.event_store,
            self.snapshot_store,
            self.reducer,
        ).recover(self.mission_id)
        self.projection = result.projection
        return self.projection

    def start(
        self,
        engagement_id: str,
        *,
        budgets: Mapping[str, int] | None = None,
    ) -> MissionProjection:
        if self.recover() is not None:
            if self.projection is None or self.projection.engagement_id != engagement_id:
                raise ValueError("mission already exists for a different engagement")
            return self.projection
        self.record(
            ProjectionEventKind.MISSION_CREATED,
            {"engagement_id": engagement_id},
            idempotency_key=f"mission:{self.mission_id}:created",
        )
        for name, remaining in sorted((budgets or {}).items()):
            self.set_budget(name, remaining)
        if self.projection is None:
            raise RuntimeError("mission projection was not created")
        self.snapshot()
        return self.projection

    def record(
        self,
        kind: ProjectionEventKind | str,
        payload: Mapping[str, Any],
        *,
        idempotency_key: str,
        correlation_id: str | None = None,
        causation_id: str | None = None,
    ) -> AppendResult:
        if self.projection is None:
            self.recover()
        event = VersionedEvent(
            mission_id=self.mission_id,
            kind=str(kind),
            payload=payload,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
            causation_id=causation_id,
        )
        result = self.event_store.append(event)
        if result.inserted:
            self.projection = self.reducer.apply(
                self.projection,
                result.stored.event,
                result.stored.sequence,
            )
            if self.projection.sequence % self.snapshot_interval == 0:
                self.snapshot()
        elif self.projection is None or self.projection.sequence < result.stored.sequence:
            self.recover()
        return result

    def set_status(self, status: str, *, key: str) -> AppendResult:
        return self.record(
            ProjectionEventKind.MISSION_STATUS_CHANGED,
            {"status": status},
            idempotency_key=key,
        )

    def revise_graphs(self, asset: int, exploration: int, *, key: str) -> AppendResult:
        return self.record(
            ProjectionEventKind.GRAPH_REVISED,
            {"asset": asset, "exploration": exploration},
            idempotency_key=key,
        )

    def spawn_solver(self, solver_id: str, *, key: str) -> AppendResult:
        return self.record(
            ProjectionEventKind.SOLVER_SPAWNED,
            {"solver_id": solver_id},
            idempotency_key=key,
        )

    def retire_solver(self, solver_id: str, *, key: str) -> AppendResult:
        return self.record(
            ProjectionEventKind.SOLVER_RETIRED,
            {"solver_id": solver_id},
            idempotency_key=key,
        )

    def set_budget(self, name: str, remaining: int, *, key: str | None = None) -> AppendResult:
        return self.record(
            ProjectionEventKind.BUDGET_SET,
            {"name": name, "remaining": remaining},
            idempotency_key=key or f"budget:{self.mission_id}:{name}:initial",
        )

    def consume_budget(self, name: str, amount: int, *, key: str) -> AppendResult:
        return self.record(
            ProjectionEventKind.BUDGET_CONSUMED,
            {"name": name, "amount": amount},
            idempotency_key=key,
        )

    def snapshot(self) -> None:
        if self.projection is None:
            raise ValueError("cannot snapshot a mission that has not started")
        self.snapshot_store.save(
            self.mission_id,
            self.projection.sequence,
            self.projection.to_state(),
        )
