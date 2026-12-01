from __future__ import annotations

import pytest

from xlayer_offensive_ai.graphs import (
    AssetEntity,
    EvidenceRef,
    GraphRevisionConflictError,
    Hypothesis,
    HypothesisStatus,
    SQLiteDualGraphStore,
)


def evidence(evidence_id: str) -> EvidenceRef:
    return EvidenceRef(
        evidence_id=evidence_id,
        artifact_uri=f"artifact://sha256/{'a' * 64}",
        sha256="a" * 64,
        collector="browser-observer",
    )


def test_sqlite_graph_persists_facts_hypotheses_and_revisions(tmp_path) -> None:
    database = tmp_path / "graphs.db"
    store = SQLiteDualGraphStore(database, "mission-1")
    store.add_evidence(evidence("evidence-1"))
    asset_revision = store.upsert_asset(
        AssetEntity(
            entity_id="route-1",
            kind="route",
            attributes={"path": "/account"},
            evidence_ids=("evidence-1",),
        ),
        expected_revision=0,
    )
    exploration_revision = store.add_hypothesis(
        Hypothesis(
            hypothesis_id="hypothesis-1",
            statement="authorization behavior may differ across identities",
            target_entity_ids=("route-1",),
            confidence=0.4,
        ),
        expected_revision=0,
    )
    store.close()

    reopened = SQLiteDualGraphStore(database, "mission-1")

    assert asset_revision == 1
    assert exploration_revision == 1
    assert reopened.asset("route-1").attributes["path"] == "/account"
    assert reopened.hypothesis("hypothesis-1").status is HypothesisStatus.OPEN
    assert reopened.revisions().asset == 1
    assert reopened.revisions().exploration == 1


def test_sqlite_graph_rejects_stale_writers(tmp_path) -> None:
    database = tmp_path / "graphs.db"
    first = SQLiteDualGraphStore(database, "mission-1")
    stale = SQLiteDualGraphStore(database, "mission-1")
    first.add_evidence(evidence("evidence-1"))
    first.upsert_asset(
        AssetEntity("route-1", "route", evidence_ids=("evidence-1",)),
        expected_revision=0,
    )

    with pytest.raises(GraphRevisionConflictError, match="stale asset"):
        stale.upsert_asset(
            AssetEntity("route-2", "route", evidence_ids=("evidence-1",)),
            expected_revision=0,
        )

    assert first.revisions().asset == 1


def test_contradicting_evidence_creates_audit_record(tmp_path) -> None:
    store = SQLiteDualGraphStore(tmp_path / "graphs.db", "mission-1")
    store.add_evidence(evidence("evidence-1"))
    store.add_evidence(evidence("evidence-2"))
    store.upsert_asset(
        AssetEntity("route-1", "route", evidence_ids=("evidence-1",)),
        expected_revision=0,
    )
    store.add_hypothesis(
        Hypothesis(
            "hypothesis-1",
            "response may cross an authorization boundary",
            ("route-1",),
            0.5,
        ),
        expected_revision=0,
    )

    revision = store.resolve_hypothesis(
        "hypothesis-1",
        status=HypothesisStatus.REJECTED,
        confidence=0.05,
        contradicting_evidence_ids=("evidence-2",),
        contradiction_reason="independent replay preserved the boundary",
        expected_revision=1,
    )

    contradictions = store.contradictions()
    assert revision == 2
    assert store.open_hypotheses() == ()
    assert contradictions[0].hypothesis_id == "hypothesis-1"
    assert contradictions[0].evidence_id == "evidence-2"
    assert "preserved" in contradictions[0].reason


def test_graph_requires_known_evidence_and_assets(tmp_path) -> None:
    store = SQLiteDualGraphStore(tmp_path / "graphs.db", "mission-1")

    with pytest.raises(ValueError, match="unknown evidence"):
        store.upsert_asset(
            AssetEntity("route-1", "route", evidence_ids=("missing",)),
            expected_revision=0,
        )

    with pytest.raises(ValueError, match="unknown asset"):
        store.add_hypothesis(
            Hypothesis("hypothesis-1", "statement", ("missing",), 0.2),
            expected_revision=0,
        )
