from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class VerdictKind(StrEnum):
    REPRODUCED = "reproduced"
    REJECTED = "rejected"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True, slots=True)
class EvidenceBundle:
    candidate_id: str
    target_ref: str
    identity_ref: str
    exact_input_refs: tuple[str, ...]
    before_state_ref: str
    after_state_ref: str
    impact_statement: str
    root_cause: str
    remediation: str
    replay_trace_ref: str


@dataclass(frozen=True, slots=True)
class ValidationVerdict:
    candidate_id: str
    kind: VerdictKind
    validator_run_id: str
    reproduced_evidence_refs: tuple[str, ...]
    reason: str


@dataclass(frozen=True, slots=True)
class Finding:
    finding_id: str
    candidate_id: str
    target_ref: str
    impact: str
    root_cause: str
    remediation: str
    evidence_refs: tuple[str, ...]
    replay_trace_ref: str
