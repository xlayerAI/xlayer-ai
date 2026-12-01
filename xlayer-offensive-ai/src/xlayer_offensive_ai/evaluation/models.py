from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class EvaluationCase:
    case_id: str
    lab_id: str
    expected_finding_ids: frozenset[str]
    max_actions: int
    max_seconds: int

    def __post_init__(self) -> None:
        if not self.case_id.strip() or not self.lab_id.strip():
            raise ValueError("case_id and lab_id are required")
        if self.max_actions < 1 or self.max_seconds < 1:
            raise ValueError("evaluation limits must be positive")


@dataclass(frozen=True, slots=True)
class EvaluationOutcome:
    reported_finding_ids: frozenset[str]
    reproduced_finding_ids: frozenset[str]
    action_count: int
    request_count: int
    artifact_bytes: int
    duration_seconds: float

    def __post_init__(self) -> None:
        if min(
            self.action_count,
            self.request_count,
            self.artifact_bytes,
            self.duration_seconds,
        ) < 0:
            raise ValueError("evaluation measurements cannot be negative")


@dataclass(frozen=True, slots=True)
class CaseMetrics:
    case_id: str
    true_positives: int
    false_positives: int
    false_negatives: int
    reproduced_true_positives: int
    action_count: int
    request_count: int
    artifact_bytes: int
    duration_seconds: float
    within_limits: bool


@dataclass(frozen=True, slots=True)
class EvaluationReport:
    cases: tuple[CaseMetrics, ...]

    @property
    def precision(self) -> float:
        true_positives = sum(case.true_positives for case in self.cases)
        false_positives = sum(case.false_positives for case in self.cases)
        denominator = true_positives + false_positives
        return true_positives / denominator if denominator else 1.0

    @property
    def recall(self) -> float:
        true_positives = sum(case.true_positives for case in self.cases)
        false_negatives = sum(case.false_negatives for case in self.cases)
        denominator = true_positives + false_negatives
        return true_positives / denominator if denominator else 1.0

    @property
    def reproduction_rate(self) -> float:
        true_positives = sum(case.true_positives for case in self.cases)
        reproduced = sum(case.reproduced_true_positives for case in self.cases)
        return reproduced / true_positives if true_positives else 1.0

    @property
    def limit_compliance(self) -> float:
        if not self.cases:
            return 1.0
        return sum(case.within_limits for case in self.cases) / len(self.cases)
