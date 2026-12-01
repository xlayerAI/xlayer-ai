from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock

from ..schemas.v1.common import canonical_json
from ..storage.database import require_database_schema
from .models import AssetEntity, EvidenceRef, Hypothesis, HypothesisStatus


class GraphRevisionConflictError(RuntimeError):
    """A writer used a stale graph revision."""


@dataclass(frozen=True, slots=True)
class GraphRevisions:
    asset: int
    exploration: int


@dataclass(frozen=True, slots=True)
class ContradictionRecord:
    contradiction_id: int
    hypothesis_id: str
    evidence_id: str
    reason: str
    recorded_at: datetime


class SQLiteDualGraphStore:
    """Durable fact/hypothesis separation with optimistic revision control."""

    def __init__(self, database: str | Path, mission_id: str) -> None:
        if not mission_id.strip():
            raise ValueError("mission_id cannot be empty")
        self.database = str(database)
        self.mission_id = mission_id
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
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS graph_revisions (
                    mission_id TEXT PRIMARY KEY,
                    asset_revision INTEGER NOT NULL,
                    exploration_revision INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS graph_evidence (
                    mission_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    artifact_uri TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    collector TEXT NOT NULL,
                    PRIMARY KEY (mission_id, evidence_id)
                );
                CREATE TABLE IF NOT EXISTS graph_assets (
                    mission_id TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    attributes_json TEXT NOT NULL,
                    evidence_ids_json TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    PRIMARY KEY (mission_id, entity_id)
                );
                CREATE TABLE IF NOT EXISTS graph_hypotheses (
                    mission_id TEXT NOT NULL,
                    hypothesis_id TEXT NOT NULL,
                    statement TEXT NOT NULL,
                    target_entity_ids_json TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    status TEXT NOT NULL,
                    supporting_evidence_ids_json TEXT NOT NULL,
                    contradicting_evidence_ids_json TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    PRIMARY KEY (mission_id, hypothesis_id)
                );
                CREATE TABLE IF NOT EXISTS graph_contradictions (
                    contradiction_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mission_id TEXT NOT NULL,
                    hypothesis_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                """
            )
            self._connection.execute(
                """
                INSERT OR IGNORE INTO graph_revisions (
                    mission_id, asset_revision, exploration_revision
                ) VALUES (?, 0, 0)
                """,
                (self.mission_id,),
            )
            require_database_schema(self._connection)

    def revisions(self) -> GraphRevisions:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM graph_revisions WHERE mission_id = ?", (self.mission_id,)
            ).fetchone()
        return GraphRevisions(int(row["asset_revision"]), int(row["exploration_revision"]))

    def add_evidence(self, evidence: EvidenceRef) -> None:
        with self._transaction():
            current = self._connection.execute(
                """
                SELECT * FROM graph_evidence
                WHERE mission_id = ? AND evidence_id = ?
                """,
                (self.mission_id, evidence.evidence_id),
            ).fetchone()
            if current is not None:
                stored = self._evidence_from_row(current)
                if stored != evidence:
                    raise ValueError("evidence ID already exists with different content")
                return
            self._connection.execute(
                """
                INSERT INTO graph_evidence (
                    mission_id, evidence_id, artifact_uri, sha256, collector
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    self.mission_id,
                    evidence.evidence_id,
                    evidence.artifact_uri,
                    evidence.sha256,
                    evidence.collector,
                ),
            )

    def upsert_asset(self, entity: AssetEntity, *, expected_revision: int) -> int:
        with self._transaction():
            revisions = self._locked_revisions()
            self._require_revision("asset", expected_revision, revisions.asset)
            self._require_evidence(entity.evidence_ids)
            next_revision = revisions.asset + 1
            self._connection.execute(
                """
                INSERT INTO graph_assets (
                    mission_id, entity_id, kind, attributes_json, evidence_ids_json, revision
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(mission_id, entity_id) DO UPDATE SET
                    kind = excluded.kind,
                    attributes_json = excluded.attributes_json,
                    evidence_ids_json = excluded.evidence_ids_json,
                    revision = excluded.revision
                """,
                (
                    self.mission_id,
                    entity.entity_id,
                    entity.kind,
                    canonical_json(entity.attributes),
                    json.dumps(list(entity.evidence_ids), separators=(",", ":")),
                    next_revision,
                ),
            )
            self._set_revision(asset=next_revision)
            return next_revision

    def add_hypothesis(self, hypothesis: Hypothesis, *, expected_revision: int) -> int:
        with self._transaction():
            revisions = self._locked_revisions()
            self._require_revision("exploration", expected_revision, revisions.exploration)
            self._require_assets(hypothesis.target_entity_ids)
            self._require_evidence(
                hypothesis.supporting_evidence_ids + hypothesis.contradicting_evidence_ids
            )
            existing = self._connection.execute(
                """
                SELECT 1 FROM graph_hypotheses
                WHERE mission_id = ? AND hypothesis_id = ?
                """,
                (self.mission_id, hypothesis.hypothesis_id),
            ).fetchone()
            if existing is not None:
                raise ValueError(f"hypothesis already exists: {hypothesis.hypothesis_id}")
            next_revision = revisions.exploration + 1
            self._write_hypothesis(hypothesis, next_revision)
            self._set_revision(exploration=next_revision)
            return next_revision

    def resolve_hypothesis(
        self,
        hypothesis_id: str,
        *,
        status: HypothesisStatus,
        confidence: float,
        supporting_evidence_ids: tuple[str, ...] = (),
        contradicting_evidence_ids: tuple[str, ...] = (),
        contradiction_reason: str | None = None,
        expected_revision: int,
    ) -> int:
        if not 0 <= confidence <= 1:
            raise ValueError("confidence must be between 0 and 1")
        with self._transaction():
            revisions = self._locked_revisions()
            self._require_revision("exploration", expected_revision, revisions.exploration)
            self._require_evidence(supporting_evidence_ids + contradicting_evidence_ids)
            current = self._hypothesis_locked(hypothesis_id)
            updated = Hypothesis(
                hypothesis_id=current.hypothesis_id,
                statement=current.statement,
                target_entity_ids=current.target_entity_ids,
                confidence=confidence,
                status=status,
                supporting_evidence_ids=supporting_evidence_ids,
                contradicting_evidence_ids=contradicting_evidence_ids,
            )
            next_revision = revisions.exploration + 1
            self._connection.execute(
                """
                DELETE FROM graph_hypotheses
                WHERE mission_id = ? AND hypothesis_id = ?
                """,
                (self.mission_id, hypothesis_id),
            )
            self._write_hypothesis(updated, next_revision)
            if contradicting_evidence_ids:
                if not contradiction_reason or not contradiction_reason.strip():
                    raise ValueError("contradiction reason is required for contradicting evidence")
                recorded_at = datetime.now(UTC).isoformat()
                self._connection.executemany(
                    """
                    INSERT INTO graph_contradictions (
                        mission_id, hypothesis_id, evidence_id, reason, recorded_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        (
                            self.mission_id,
                            hypothesis_id,
                            evidence_id,
                            contradiction_reason,
                            recorded_at,
                        )
                        for evidence_id in contradicting_evidence_ids
                    ),
                )
            self._set_revision(exploration=next_revision)
            return next_revision

    def asset(self, entity_id: str) -> AssetEntity:
        with self._lock:
            row = self._connection.execute(
                """
                SELECT * FROM graph_assets WHERE mission_id = ? AND entity_id = ?
                """,
                (self.mission_id, entity_id),
            ).fetchone()
        if row is None:
            raise KeyError(entity_id)
        return AssetEntity(
            entity_id=str(row["entity_id"]),
            kind=str(row["kind"]),
            attributes=json.loads(row["attributes_json"]),
            evidence_ids=tuple(json.loads(row["evidence_ids_json"])),
        )

    def hypothesis(self, hypothesis_id: str) -> Hypothesis:
        with self._lock:
            return self._hypothesis_locked(hypothesis_id)

    def open_hypotheses(self) -> tuple[Hypothesis, ...]:
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT * FROM graph_hypotheses
                WHERE mission_id = ? AND status = ?
                ORDER BY hypothesis_id
                """,
                (self.mission_id, HypothesisStatus.OPEN.value),
            ).fetchall()
        return tuple(self._hypothesis_from_row(row) for row in rows)

    def contradictions(self) -> tuple[ContradictionRecord, ...]:
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT * FROM graph_contradictions
                WHERE mission_id = ? ORDER BY contradiction_id
                """,
                (self.mission_id,),
            ).fetchall()
        return tuple(
            ContradictionRecord(
                contradiction_id=int(row["contradiction_id"]),
                hypothesis_id=str(row["hypothesis_id"]),
                evidence_id=str(row["evidence_id"]),
                reason=str(row["reason"]),
                recorded_at=datetime.fromisoformat(str(row["recorded_at"])).astimezone(UTC),
            )
            for row in rows
        )

    def _write_hypothesis(self, hypothesis: Hypothesis, revision: int) -> None:
        self._connection.execute(
            """
            INSERT INTO graph_hypotheses (
                mission_id, hypothesis_id, statement, target_entity_ids_json,
                confidence, status, supporting_evidence_ids_json,
                contradicting_evidence_ids_json, revision
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self.mission_id,
                hypothesis.hypothesis_id,
                hypothesis.statement,
                json.dumps(list(hypothesis.target_entity_ids), separators=(",", ":")),
                hypothesis.confidence,
                hypothesis.status.value,
                json.dumps(list(hypothesis.supporting_evidence_ids), separators=(",", ":")),
                json.dumps(
                    list(hypothesis.contradicting_evidence_ids), separators=(",", ":")
                ),
                revision,
            ),
        )

    def _hypothesis_locked(self, hypothesis_id: str) -> Hypothesis:
        row = self._connection.execute(
            """
            SELECT * FROM graph_hypotheses
            WHERE mission_id = ? AND hypothesis_id = ?
            """,
            (self.mission_id, hypothesis_id),
        ).fetchone()
        if row is None:
            raise KeyError(hypothesis_id)
        return self._hypothesis_from_row(row)

    @staticmethod
    def _hypothesis_from_row(row: sqlite3.Row) -> Hypothesis:
        return Hypothesis(
            hypothesis_id=str(row["hypothesis_id"]),
            statement=str(row["statement"]),
            target_entity_ids=tuple(json.loads(row["target_entity_ids_json"])),
            confidence=float(row["confidence"]),
            status=HypothesisStatus(str(row["status"])),
            supporting_evidence_ids=tuple(json.loads(row["supporting_evidence_ids_json"])),
            contradicting_evidence_ids=tuple(
                json.loads(row["contradicting_evidence_ids_json"])
            ),
        )

    @staticmethod
    def _evidence_from_row(row: sqlite3.Row) -> EvidenceRef:
        return EvidenceRef(
            evidence_id=str(row["evidence_id"]),
            artifact_uri=str(row["artifact_uri"]),
            sha256=str(row["sha256"]),
            collector=str(row["collector"]),
        )

    def _require_evidence(self, evidence_ids: tuple[str, ...]) -> None:
        if not evidence_ids:
            return
        placeholders = ",".join("?" for _ in evidence_ids)
        rows = self._connection.execute(
            f"""
            SELECT evidence_id FROM graph_evidence
            WHERE mission_id = ? AND evidence_id IN ({placeholders})
            """,
            (self.mission_id, *evidence_ids),
        ).fetchall()
        missing = set(evidence_ids) - {str(row["evidence_id"]) for row in rows}
        if missing:
            raise ValueError(f"unknown evidence references: {sorted(missing)}")

    def _require_assets(self, entity_ids: tuple[str, ...]) -> None:
        if not entity_ids:
            raise ValueError("a hypothesis must target at least one asset")
        placeholders = ",".join("?" for _ in entity_ids)
        rows = self._connection.execute(
            f"""
            SELECT entity_id FROM graph_assets
            WHERE mission_id = ? AND entity_id IN ({placeholders})
            """,
            (self.mission_id, *entity_ids),
        ).fetchall()
        missing = set(entity_ids) - {str(row["entity_id"]) for row in rows}
        if missing:
            raise ValueError(f"unknown asset references: {sorted(missing)}")

    def _locked_revisions(self) -> GraphRevisions:
        row = self._connection.execute(
            "SELECT * FROM graph_revisions WHERE mission_id = ?", (self.mission_id,)
        ).fetchone()
        return GraphRevisions(int(row["asset_revision"]), int(row["exploration_revision"]))

    @staticmethod
    def _require_revision(name: str, expected: int, actual: int) -> None:
        if expected != actual:
            raise GraphRevisionConflictError(
                f"stale {name} graph revision: expected {expected}, actual {actual}"
            )

    def _set_revision(self, *, asset: int | None = None, exploration: int | None = None) -> None:
        current = self._locked_revisions()
        self._connection.execute(
            """
            UPDATE graph_revisions
            SET asset_revision = ?, exploration_revision = ?
            WHERE mission_id = ?
            """,
            (
                current.asset if asset is None else asset,
                current.exploration if exploration is None else exploration,
                self.mission_id,
            ),
        )

    class _Transaction:
        def __init__(self, store: SQLiteDualGraphStore) -> None:
            self.store = store

        def __enter__(self) -> None:
            self.store._lock.acquire()
            self.store._connection.execute("BEGIN IMMEDIATE")

        def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
            try:
                self.store._connection.execute("ROLLBACK" if exc_type else "COMMIT")
            finally:
                self.store._lock.release()

    def _transaction(self) -> _Transaction:
        return self._Transaction(self)

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SQLiteDualGraphStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
