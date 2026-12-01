from __future__ import annotations

import json
import sqlite3
from argparse import Namespace
from datetime import UTC, datetime, timedelta

import pytest

from xlayer_offensive_ai.cli import _run
from xlayer_offensive_ai.coordinator import PersistentCoordinatorRuntime
from xlayer_offensive_ai.replay import ReplayEngine
from xlayer_offensive_ai.scheduler import (
    BudgetExceededError,
    BudgetLedger,
    InformationGainScheduler,
    LeaseRegistry,
    LeaseState,
    TaskCandidate,
)
from xlayer_offensive_ai.schemas import (
    CommandEnvelope,
    ObservationEnvelope,
    UnsupportedSchemaVersionError,
    VersionedEvent,
)
from xlayer_offensive_ai.storage import (
    ContentAddressedArtifactStore,
    IdempotencyConflictError,
    SQLiteEventStore,
    SQLiteSnapshotStore,
    UnsupportedDatabaseSchemaError,
)


def test_versioned_envelopes_round_trip_and_reject_unknown_versions() -> None:
    command = CommandEnvelope(
        mission_id="mission-1",
        kind="solver.spawn",
        capability="browser.observe",
        payload={"target": "asset://route-1"},
        expected_graph_revision=4,
        idempotency_key="command-1",
    )
    observation = ObservationEnvelope(
        mission_id="mission-1",
        task_id="task-1",
        source="browser-1",
        summary="state delta captured",
        evidence_refs=("artifact://sha256/" + ("a" * 64),),
        state_delta={"status": [200, 403]},
    )

    assert CommandEnvelope.from_dict(command.to_dict()) == command
    assert ObservationEnvelope.from_dict(observation.to_dict()) == observation

    invalid = VersionedEvent(mission_id="mission-1", kind="mission.created").to_dict()
    invalid["schema_version"] = 999
    with pytest.raises(UnsupportedSchemaVersionError):
        VersionedEvent.from_dict(invalid)


def test_event_store_deduplicates_and_detects_idempotency_conflicts(tmp_path) -> None:
    store = SQLiteEventStore(tmp_path / "runtime.db")
    event = VersionedEvent(
        mission_id="mission-1",
        kind="mission.created",
        payload={"engagement_id": "engagement-1"},
        idempotency_key="mission-created",
    )

    inserted = store.append(event)
    duplicate = store.append(
        VersionedEvent(
            mission_id="mission-1",
            kind="mission.created",
            payload={"engagement_id": "engagement-1"},
            idempotency_key="mission-created",
        )
    )

    assert inserted.inserted
    assert not duplicate.inserted
    assert duplicate.stored.sequence == 1
    assert len(store.load("mission-1")) == 1

    with pytest.raises(IdempotencyConflictError):
        store.append(
            VersionedEvent(
                mission_id="mission-1",
                kind="mission.created",
                payload={"engagement_id": "different"},
                idempotency_key="mission-created",
            )
        )


def test_event_sequences_are_contiguous_per_mission(tmp_path) -> None:
    store = SQLiteEventStore(tmp_path / "events.db")
    first_a = store.append(VersionedEvent("mission-a", "mission.created"))
    first_b = store.append(VersionedEvent("mission-b", "mission.created"))
    second_a = store.append(VersionedEvent("mission-a", "mission.status_changed"))

    assert first_a.stored.sequence == 1
    assert first_b.stored.sequence == 1
    assert second_a.stored.sequence == 2


def test_persistent_runtime_recovers_snapshot_and_tail_events(tmp_path) -> None:
    database = tmp_path / "runtime.db"
    event_store = SQLiteEventStore(database)
    snapshot_store = SQLiteSnapshotStore(database)
    runtime = PersistentCoordinatorRuntime(
        "mission-1", event_store, snapshot_store, snapshot_interval=3
    )
    runtime.start("engagement-1", budgets={"requests": 10})
    runtime.set_status("active", key="status-active")
    runtime.spawn_solver("solver-1", key="solver-1-spawn")
    runtime.consume_budget("requests", 2, key="requests-2")
    runtime.revise_graphs(2, 3, key="graphs-2-3")

    restarted = PersistentCoordinatorRuntime("mission-1", event_store, snapshot_store)
    projection = restarted.recover()

    assert projection is not None
    assert projection.status == "active"
    assert projection.active_solver_ids == {"solver-1"}
    assert projection.remaining_budgets["requests"] == 8
    assert projection.asset_graph_revision == 2
    assert projection.exploration_graph_revision == 3
    assert projection.sequence == 6


def test_runtime_retry_does_not_apply_event_twice(tmp_path) -> None:
    database = tmp_path / "runtime.db"
    events = SQLiteEventStore(database)
    snapshots = SQLiteSnapshotStore(database)
    runtime = PersistentCoordinatorRuntime("mission-1", events, snapshots)
    runtime.start("engagement-1", budgets={"requests": 4})

    first = runtime.consume_budget("requests", 1, key="consume-once")
    retry = runtime.consume_budget("requests", 1, key="consume-once")

    assert first.inserted
    assert not retry.inserted
    assert runtime.projection is not None
    assert runtime.projection.remaining_budgets["requests"] == 3


def test_full_replay_is_deterministic(tmp_path) -> None:
    database = tmp_path / "runtime.db"
    events = SQLiteEventStore(database)
    snapshots = SQLiteSnapshotStore(database)
    runtime = PersistentCoordinatorRuntime("mission-1", events, snapshots)
    runtime.start("engagement-1", budgets={"actions": 5})
    runtime.set_status("active", key="active")
    runtime.spawn_solver("solver-1", key="spawn")
    runtime.retire_solver("solver-1", key="retire")

    engine = ReplayEngine(events, snapshots)
    full = engine.replay("mission-1")
    from_snapshot = engine.replay("mission-1", use_snapshot=True)

    assert full.state == from_snapshot.state
    assert full.fingerprint == from_snapshot.fingerprint
    assert full.sequence == 5


async def test_replay_cli_prints_verified_state(tmp_path, capsys) -> None:
    database = tmp_path / "runtime.db"
    events = SQLiteEventStore(database)
    snapshots = SQLiteSnapshotStore(database)
    runtime = PersistentCoordinatorRuntime("mission-cli", events, snapshots)
    runtime.start("engagement-cli", budgets={"actions": 2})
    runtime.set_status("active", key="active")
    events.close()
    snapshots.close()

    exit_code = await _run(
        Namespace(
            command="replay",
            database=database,
            mission="mission-cli",
            use_snapshot=False,
        )
    )
    output = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert output["mission_id"] == "mission-cli"
    assert output["state"]["status"] == "active"
    assert len(output["fingerprint"]) == 64


def test_snapshot_tampering_is_detected(tmp_path) -> None:
    database = tmp_path / "runtime.db"
    store = SQLiteSnapshotStore(database)
    store.save("mission-1", 1, {"mission_id": "mission-1", "sequence": 1})
    store.close()

    connection = sqlite3.connect(database)
    with connection:
        connection.execute(
            "UPDATE snapshots SET state_json = ? WHERE mission_id = ?",
            (json.dumps({"mission_id": "tampered"}), "mission-1"),
        )
    connection.close()

    reopened = SQLiteSnapshotStore(database)
    with pytest.raises(ValueError, match="hash verification"):
        reopened.load("mission-1")


def test_unknown_database_schema_version_fails_closed(tmp_path) -> None:
    database = tmp_path / "future.db"
    connection = sqlite3.connect(database)
    connection.execute("PRAGMA user_version = 999")
    connection.close()

    with pytest.raises(UnsupportedDatabaseSchemaError):
        SQLiteEventStore(database)


def test_artifact_store_is_content_addressed_and_verifies_reads(tmp_path) -> None:
    store = ContentAddressedArtifactStore(tmp_path / "artifacts")
    first = store.put_json({"status": 200, "route": "/account"})
    second = store.put_json({"route": "/account", "status": 200})

    assert first.sha256 == second.sha256
    assert first.path == second.path
    assert store.verify(first.uri)
    assert json.loads(store.read(first.uri)) == {"route": "/account", "status": 200}

    first.path.write_bytes(b"tampered")
    assert not store.verify(first.uri)


def test_information_gain_scheduler_respects_dependencies_and_cost() -> None:
    scheduler = InformationGainScheduler()
    candidates = (
        TaskCandidate("expensive", 1.0, 1.0, 10.0),
        TaskCandidate("efficient", 0.8, 0.8, 1.0),
        TaskCandidate("blocked", 1.0, 1.0, 1.0, dependency_ids=("prerequisite",)),
    )

    ranked = scheduler.rank(candidates)
    selected = scheduler.select(candidates, max_tasks=2, max_total_cost=2.0)

    assert [item.candidate.task_id for item in ranked] == ["efficient", "expensive"]
    assert [item.candidate.task_id for item in selected] == ["efficient"]


def test_budget_ledger_reserves_atomically_and_releases_capacity() -> None:
    ledger = BudgetLedger({"requests": 5, "artifacts": 100})
    ledger.reserve("task-1", {"requests": 3, "artifacts": 40})

    with pytest.raises(BudgetExceededError):
        ledger.reserve("task-2", {"requests": 3})

    ledger.release("task-1")
    ledger.reserve("task-2", {"requests": 3})
    ledger.commit("task-2", actual={"requests": 2})

    assert ledger.remaining("requests") == 3
    assert ledger.snapshot()["requests"]["spent"] == 2


def test_lease_registry_expires_and_allows_reassignment() -> None:
    registry = LeaseRegistry()
    now = datetime(2026, 1, 1, tzinfo=UTC)
    original = registry.acquire("task-1", "worker-a", ttl_seconds=10, now=now)

    with pytest.raises(ValueError, match="already leased"):
        registry.acquire("task-1", "worker-b", ttl_seconds=10, now=now)

    expired = registry.expire(now=now + timedelta(seconds=11))
    replacement = registry.acquire(
        "task-1",
        "worker-b",
        ttl_seconds=10,
        now=now + timedelta(seconds=11),
    )

    assert expired[0].state is LeaseState.EXPIRED
    assert registry.get(original.lease_id).state is LeaseState.EXPIRED
    assert replacement.owner_id == "worker-b"
