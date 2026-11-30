from __future__ import annotations

from .models import SolverResult, SolverStatus, SolverTask


class SolverLifecycle:
    """Tracks short-lived Solver tasks and guarantees explicit retirement."""

    def __init__(self) -> None:
        self._tasks: dict[str, SolverTask] = {}
        self._status: dict[str, SolverStatus] = {}
        self._results: dict[str, SolverResult] = {}

    def create(self, task: SolverTask) -> None:
        if task.task_id in self._tasks:
            raise ValueError(f"Solver task already exists: {task.task_id}")
        self._tasks[task.task_id] = task
        self._status[task.task_id] = SolverStatus.REQUESTED

    def activate(self, task_id: str) -> None:
        self._require(task_id, SolverStatus.REQUESTED)
        self._status[task_id] = SolverStatus.ACTIVE

    def finish(self, result: SolverResult) -> None:
        self._require(result.task_id, SolverStatus.ACTIVE)
        if result.status not in {
            SolverStatus.COMPLETED,
            SolverStatus.BLOCKED,
            SolverStatus.DISPROVED,
        }:
            raise ValueError("a Solver result must be completed, blocked, or disproved")
        self._results[result.task_id] = result
        self._status[result.task_id] = result.status

    def retire(self, task_id: str) -> None:
        current = self._status[task_id]
        if current not in {
            SolverStatus.COMPLETED,
            SolverStatus.BLOCKED,
            SolverStatus.DISPROVED,
        }:
            raise ValueError(f"cannot retire Solver task from state {current}")
        self._status[task_id] = SolverStatus.RETIRED

    def status(self, task_id: str) -> SolverStatus:
        return self._status[task_id]

    def active_task_ids(self) -> tuple[str, ...]:
        return tuple(
            sorted(
                task_id for task_id, status in self._status.items() if status is SolverStatus.ACTIVE
            )
        )

    def result(self, task_id: str) -> SolverResult:
        return self._results[task_id]

    def _require(self, task_id: str, expected: SolverStatus) -> None:
        current = self._status[task_id]
        if current is not expected:
            raise ValueError(f"expected Solver state {expected}, found {current}")
