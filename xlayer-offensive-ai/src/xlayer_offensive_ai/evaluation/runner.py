from __future__ import annotations

from collections.abc import Awaitable, Callable

from .labs import LabDefinition, LabRegistry
from .models import CaseMetrics, EvaluationCase, EvaluationOutcome, EvaluationReport

EvaluationExecutor = Callable[[EvaluationCase, LabDefinition], Awaitable[EvaluationOutcome]]


class EvaluationRunner:
    """Resets each lab around execution and produces deterministic aggregate metrics."""

    def __init__(self, labs: LabRegistry, executor: EvaluationExecutor) -> None:
        self.labs = labs
        self.executor = executor

    async def run(self, cases: tuple[EvaluationCase, ...]) -> EvaluationReport:
        if len({case.case_id for case in cases}) != len(cases):
            raise ValueError("evaluation case IDs must be unique")
        metrics = []
        for case in cases:
            lab = self.labs.get(case.lab_id)
            await self.labs.reset(case.lab_id)
            try:
                outcome = await self.executor(case, lab)
            finally:
                await self.labs.reset(case.lab_id)
            metrics.append(self._measure(case, outcome))
        return EvaluationReport(tuple(metrics))

    @staticmethod
    def _measure(case: EvaluationCase, outcome: EvaluationOutcome) -> CaseMetrics:
        expected = case.expected_finding_ids
        reported = outcome.reported_finding_ids
        true_positives = reported & expected
        return CaseMetrics(
            case_id=case.case_id,
            true_positives=len(true_positives),
            false_positives=len(reported - expected),
            false_negatives=len(expected - reported),
            reproduced_true_positives=len(outcome.reproduced_finding_ids & true_positives),
            action_count=outcome.action_count,
            request_count=outcome.request_count,
            artifact_bytes=outcome.artifact_bytes,
            duration_seconds=outcome.duration_seconds,
            within_limits=(
                outcome.action_count <= case.max_actions
                and outcome.duration_seconds <= case.max_seconds
            ),
        )
