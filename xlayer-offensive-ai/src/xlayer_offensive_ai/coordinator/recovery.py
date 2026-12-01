from __future__ import annotations

from dataclasses import dataclass

from ..storage import SQLiteEventStore, SQLiteSnapshotStore
from .reducer import MissionProjection, MissionReducer


@dataclass(frozen=True, slots=True)
class RecoveryResult:
    projection: MissionProjection | None
    events_replayed: int
    snapshot_sequence: int


class MissionRecovery:
    def __init__(
        self,
        event_store: SQLiteEventStore,
        snapshot_store: SQLiteSnapshotStore | None = None,
        reducer: MissionReducer | None = None,
    ) -> None:
        self.event_store = event_store
        self.snapshot_store = snapshot_store
        self.reducer = reducer or MissionReducer()

    def recover(self, mission_id: str, *, use_snapshot: bool = True) -> RecoveryResult:
        projection: MissionProjection | None = None
        snapshot_sequence = 0
        if use_snapshot and self.snapshot_store is not None:
            snapshot = self.snapshot_store.load(mission_id)
            if snapshot is not None:
                projection = MissionProjection.from_state(dict(snapshot.state))
                if projection.mission_id != mission_id:
                    raise ValueError("snapshot mission_id does not match requested mission")
                if projection.sequence != snapshot.sequence:
                    raise ValueError("snapshot state sequence does not match snapshot metadata")
                snapshot_sequence = snapshot.sequence

        stored_events = self.event_store.load(mission_id, after_sequence=snapshot_sequence)
        for stored in stored_events:
            projection = self.reducer.apply(projection, stored.event, stored.sequence)
        return RecoveryResult(projection, len(stored_events), snapshot_sequence)
