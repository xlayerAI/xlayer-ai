from __future__ import annotations

from dataclasses import replace

from .models import AssetEntity, EvidenceRef, Hypothesis, HypothesisStatus


class DualGraphMemory:
    """In-memory contract for independent Asset and Exploration graphs."""

    def __init__(self) -> None:
        self._assets: dict[str, AssetEntity] = {}
        self._hypotheses: dict[str, Hypothesis] = {}
        self._evidence: dict[str, EvidenceRef] = {}
        self.asset_revision = 0
        self.exploration_revision = 0

    def add_evidence(self, evidence: EvidenceRef) -> None:
        self._evidence[evidence.evidence_id] = evidence

    def upsert_asset(self, entity: AssetEntity) -> None:
        missing = set(entity.evidence_ids) - self._evidence.keys()
        if missing:
            raise ValueError(f"unknown evidence references: {sorted(missing)}")
        self._assets[entity.entity_id] = entity
        self.asset_revision += 1

    def add_hypothesis(self, hypothesis: Hypothesis) -> None:
        missing = set(hypothesis.target_entity_ids) - self._assets.keys()
        if missing:
            raise ValueError(f"unknown asset references: {sorted(missing)}")
        self._hypotheses[hypothesis.hypothesis_id] = hypothesis
        self.exploration_revision += 1

    def resolve_hypothesis(
        self,
        hypothesis_id: str,
        *,
        status: HypothesisStatus,
        confidence: float,
        supporting_evidence_ids: tuple[str, ...] = (),
        contradicting_evidence_ids: tuple[str, ...] = (),
    ) -> Hypothesis:
        unknown = (
            set(supporting_evidence_ids) | set(contradicting_evidence_ids)
        ) - self._evidence.keys()
        if unknown:
            raise ValueError(f"unknown evidence references: {sorted(unknown)}")
        current = self._hypotheses[hypothesis_id]
        updated = replace(
            current,
            status=status,
            confidence=confidence,
            supporting_evidence_ids=supporting_evidence_ids,
            contradicting_evidence_ids=contradicting_evidence_ids,
        )
        self._hypotheses[hypothesis_id] = updated
        self.exploration_revision += 1
        return updated

    def asset(self, entity_id: str) -> AssetEntity:
        return self._assets[entity_id]

    def hypothesis(self, hypothesis_id: str) -> Hypothesis:
        return self._hypotheses[hypothesis_id]

    def open_hypotheses(self) -> tuple[Hypothesis, ...]:
        return tuple(
            sorted(
                (
                    item
                    for item in self._hypotheses.values()
                    if item.status is HypothesisStatus.OPEN
                ),
                key=lambda item: item.hypothesis_id,
            )
        )
