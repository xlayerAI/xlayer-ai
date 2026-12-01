from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from typing import Any

from ..schemas.envelope import CURRENT_SCHEMA_VERSION, require_supported_schema
from ..schemas.v1.common import canonical_json
from .database import require_database_schema


@dataclass(frozen=True, slots=True)
class SnapshotRecord:
    mission_id: str
    sequence: int
    state: Mapping[str, Any]
    state_hash: str
    schema_version: int
    recorded_at: datetime


class SQLiteSnapshotStore:
    """Latest verified projection snapshot per mission."""

    def __init__(self, database: str | Path) -> None:
        self.database = str(database)
        if self.database != ":memory:":
            Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(self.database, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        with self._connection:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    mission_id TEXT PRIMARY KEY,
                    sequence INTEGER NOT NULL,
                    schema_version INTEGER NOT NULL,
                    state_json TEXT NOT NULL,
                    state_hash TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )
                """
            )
            require_database_schema(self._connection)

    def save(
        self,
        mission_id: str,
        sequence: int,
        state: Mapping[str, Any],
        *,
        schema_version: int = CURRENT_SCHEMA_VERSION,
    ) -> SnapshotRecord:
        require_supported_schema(schema_version)
        if sequence < 0:
            raise ValueError("snapshot sequence cannot be negative")
        state_json = canonical_json(state)
        state_hash = hashlib.sha256(state_json.encode()).hexdigest()
        recorded_at = datetime.now(UTC)
        with self._lock, self._connection:
            current = self._connection.execute(
                "SELECT sequence FROM snapshots WHERE mission_id = ?", (mission_id,)
            ).fetchone()
            if current is not None and sequence < int(current["sequence"]):
                raise ValueError("snapshot sequence cannot move backwards")
            self._connection.execute(
                """
                INSERT INTO snapshots (
                    mission_id, sequence, schema_version, state_json, state_hash, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(mission_id) DO UPDATE SET
                    sequence = excluded.sequence,
                    schema_version = excluded.schema_version,
                    state_json = excluded.state_json,
                    state_hash = excluded.state_hash,
                    recorded_at = excluded.recorded_at
                """,
                (
                    mission_id,
                    sequence,
                    schema_version,
                    state_json,
                    state_hash,
                    recorded_at.isoformat(),
                ),
            )
        return SnapshotRecord(
            mission_id,
            sequence,
            dict(state),
            state_hash,
            schema_version,
            recorded_at,
        )

    def load(self, mission_id: str) -> SnapshotRecord | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM snapshots WHERE mission_id = ?", (mission_id,)
            ).fetchone()
        if row is None:
            return None
        require_supported_schema(int(row["schema_version"]))
        state_json = str(row["state_json"])
        actual_hash = hashlib.sha256(state_json.encode()).hexdigest()
        if actual_hash != row["state_hash"]:
            raise ValueError("snapshot hash verification failed")
        return SnapshotRecord(
            mission_id=str(row["mission_id"]),
            sequence=int(row["sequence"]),
            state=json.loads(state_json),
            state_hash=str(row["state_hash"]),
            schema_version=int(row["schema_version"]),
            recorded_at=datetime.fromisoformat(str(row["recorded_at"])).astimezone(UTC),
        )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SQLiteSnapshotStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
