from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TaskCandidate:
    task_id: str
    expected_information_gain: float
    confidence: float
    estimated_cost: float
    urgency: float = 0.0
    dependency_ids: tuple[str, ...] = ()
    enabled: bool = True

    def __post_init__(self) -> None:
        if not self.task_id.strip():
            raise ValueError("task_id cannot be empty")
        for name, value in (
            ("expected_information_gain", self.expected_information_gain),
            ("confidence", self.confidence),
            ("urgency", self.urgency),
        ):
            if not 0 <= value <= 1:
                raise ValueError(f"{name} must be between 0 and 1")
        if self.estimated_cost <= 0:
            raise ValueError("estimated_cost must be positive")


@dataclass(frozen=True, slots=True)
class RankedTask:
    candidate: TaskCandidate
    score: float


class InformationGainScheduler:
    """Ranks ready tasks by expected learning value per unit of bounded cost."""

    def rank(
        self,
        candidates: tuple[TaskCandidate, ...],
        *,
        completed_task_ids: frozenset[str] = frozenset(),
    ) -> tuple[RankedTask, ...]:
        ranked = []
        for candidate in candidates:
            if not candidate.enabled:
                continue
            if not set(candidate.dependency_ids).issubset(completed_task_ids):
                continue
            confidence_weight = 0.5 + (0.5 * candidate.confidence)
            urgency_weight = 1.0 + candidate.urgency
            score = (
                candidate.expected_information_gain * confidence_weight * urgency_weight
            ) / candidate.estimated_cost
            ranked.append(RankedTask(candidate, score))
        return tuple(sorted(ranked, key=lambda item: (-item.score, item.candidate.task_id)))

    def select(
        self,
        candidates: tuple[TaskCandidate, ...],
        *,
        completed_task_ids: frozenset[str] = frozenset(),
        max_tasks: int,
        max_total_cost: float,
    ) -> tuple[RankedTask, ...]:
        if max_tasks < 1 or max_total_cost <= 0:
            raise ValueError("selection limits must be positive")
        selected: list[RankedTask] = []
        total_cost = 0.0
        for ranked in self.rank(candidates, completed_task_ids=completed_task_ids):
            next_cost = total_cost + ranked.candidate.estimated_cost
            if next_cost > max_total_cost:
                continue
            selected.append(ranked)
            total_cost = next_cost
            if len(selected) == max_tasks:
                break
        return tuple(selected)
