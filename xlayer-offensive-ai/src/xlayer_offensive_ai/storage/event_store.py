from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import Any

from ..schemas.v1 import VersionedEvent
from ..schemas.v1.common import canonical_json
from .database import require_database_schema


class IdempotencyConflictError(ValueError):
    """The same idempotency key was reused for a different logical event."""


@dataclass(frozen=True, slots=True)
class StoredEvent:
    sequence: int
    event: VersionedEvent


@dataclass(frozen=True, slots=True)
class AppendResult:
    stored: StoredEvent
    inserted: bool


class SQLiteEventStore:
    """Append-only SQLite event log with deterministic ordering and deduplication."""

    def __init__(self, database: str | Path) -> None:
        self.database = str(database)
        if self.database != ":memory:":
            Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(
            self.database,
            check_same_thread=False,
            isolation_level=None,
        )
        self._connection.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._connection.execute("PRAGMA foreign_keys = ON")
            if self.database != ":memory:":
                self._connection.execute("PRAGMA journal_mode = WAL")
                self._connection.execute("PRAGMA synchronous = FULL")
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    global_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    mission_sequence INTEGER NOT NULL,
                    event_id TEXT NOT NULL UNIQUE,
                    mission_id TEXT NOT NULL,
                    schema_version INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    idempotency_key TEXT UNIQUE,
                    correlation_id TEXT,
                    causation_id TEXT,
                    payload_json TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_events_mission_sequence_unique
                    ON events(mission_id, mission_sequence);
                CREATE INDEX IF NOT EXISTS idx_events_mission_sequence
                    ON events(mission_id, mission_sequence);
                """
            )
            require_database_schema(self._connection)

    def append(self, event: VersionedEvent) -> AppendResult:
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                duplicate = self._find_duplicate(event)
                if duplicate is not None:
                    self._connection.execute("COMMIT")
                    return AppendResult(duplicate, inserted=False)
                sequence_row = self._connection.execute(
                    """
                    SELECT COALESCE(MAX(mission_sequence), 0) + 1 AS next_sequence
                    FROM events WHERE mission_id = ?
                    """,
                    (event.mission_id,),
                ).fetchone()
                sequence = int(sequence_row["next_sequence"])
                self._connection.execute(
                    """
                    INSERT INTO events (
                        mission_sequence, event_id, mission_id, schema_version, kind, occurred_at,
                        idempotency_key, correlation_id, causation_id, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sequence,
                        event.event_id,
                        event.mission_id,
                        event.schema_version,
                        event.kind,
                        event.occurred_at.isoformat(),
                        event.idempotency_key,
                        event.correlation_id,
                        event.causation_id,
                        canonical_json(event.payload),
                    ),
                )
                self._connection.execute("COMMIT")
                return AppendResult(StoredEvent(sequence, event), inserted=True)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _find_duplicate(self, event: VersionedEvent) -> StoredEvent | None:
        row = self._connection.execute(
            "SELECT * FROM events WHERE event_id = ?", (event.event_id,)
        ).fetchone()
        if row is not None:
            stored = self._row_to_stored(row)
            self._require_same_logical_event(stored.event, event)
            return stored

        if event.idempotency_key is None:
            return None
        row = self._connection.execute(
            "SELECT * FROM events WHERE idempotency_key = ?", (event.idempotency_key,)
        ).fetchone()
        if row is None:
            return None
        stored = self._row_to_stored(row)
        self._require_same_logical_event(stored.event, event)
        return stored

    @staticmethod
    def _require_same_logical_event(stored: VersionedEvent, incoming: VersionedEvent) -> None:
        stored_signature = (
            stored.mission_id,
            stored.schema_version,
            stored.kind,
            canonical_json(stored.payload),
        )
        incoming_signature = (
            incoming.mission_id,
            incoming.schema_version,
            incoming.kind,
            canonical_json(incoming.payload),
        )
        if stored_signature != incoming_signature:
            raise IdempotencyConflictError(
                "event or idempotency key already exists with different content"
            )

    def load(self, mission_id: str, *, after_sequence: int = 0) -> tuple[StoredEvent, ...]:
        if after_sequence < 0:
            raise ValueError("after_sequence cannot be negative")
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT * FROM events
                WHERE mission_id = ? AND mission_sequence > ?
                ORDER BY mission_sequence ASC
                """,
                (mission_id, after_sequence),
            ).fetchall()
        return tuple(self._row_to_stored(row) for row in rows)

    def get(self, event_id: str) -> StoredEvent | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM events WHERE event_id = ?", (event_id,)
            ).fetchone()
        return self._row_to_stored(row) if row is not None else None

    def mission_ids(self) -> tuple[str, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT DISTINCT mission_id FROM events ORDER BY mission_id"
            ).fetchall()
        return tuple(str(row["mission_id"]) for row in rows)

    def latest_sequence(self, mission_id: str) -> int:
        with self._lock:
            row = self._connection.execute(
                """
                SELECT COALESCE(MAX(mission_sequence), 0) AS sequence
                FROM events WHERE mission_id = ?
                """,
                (mission_id,),
            ).fetchone()
        return int(row["sequence"])

    def iter_all(self) -> Iterator[StoredEvent]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM events ORDER BY global_sequence ASC"
            ).fetchall()
        yield from (self._row_to_stored(row) for row in rows)

    @staticmethod
    def _row_to_stored(row: sqlite3.Row) -> StoredEvent:
        data: dict[str, Any] = {
            "schema_version": row["schema_version"],
            "event_id": row["event_id"],
            "mission_id": row["mission_id"],
            "kind": row["kind"],
            "occurred_at": row["occurred_at"],
            "idempotency_key": row["idempotency_key"],
            "correlation_id": row["correlation_id"],
            "causation_id": row["causation_id"],
            "payload": json.loads(row["payload_json"]),
        }
        return StoredEvent(int(row["mission_sequence"]), VersionedEvent.from_dict(data))

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SQLiteEventStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
