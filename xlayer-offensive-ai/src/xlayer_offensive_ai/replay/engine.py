from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from ..coordinator.recovery import MissionRecovery
from ..schemas.v1.common import canonical_json
from ..storage import SQLiteEventStore, SQLiteSnapshotStore


@dataclass(frozen=True, slots=True)
class ReplayResult:
    mission_id: str
    sequence: int
    events_replayed: int
    state: dict[str, Any]
    fingerprint: str


class ReplayEngine:
    def __init__(
        self,
        event_store: SQLiteEventStore,
        snapshot_store: SQLiteSnapshotStore | None = None,
    ) -> None:
        self.event_store = event_store
        self.snapshot_store = snapshot_store

    def replay(self, mission_id: str, *, use_snapshot: bool = False) -> ReplayResult:
        recovery = MissionRecovery(
            self.event_store,
            self.snapshot_store if use_snapshot else None,
        ).recover(mission_id, use_snapshot=use_snapshot)
        if recovery.projection is None:
            raise KeyError(f"mission not found: {mission_id}")
        state = recovery.projection.to_state()
        fingerprint = hashlib.sha256(canonical_json(state).encode()).hexdigest()
        return ReplayResult(
            mission_id=mission_id,
            sequence=recovery.projection.sequence,
            events_replayed=recovery.events_replayed,
            state=state,
            fingerprint=fingerprint,
        )
