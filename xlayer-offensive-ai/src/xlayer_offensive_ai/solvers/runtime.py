from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from time import monotonic

from ..scheduler import BudgetLedger, LeaseRegistry, LeaseState
from .lifecycle import SolverLifecycle
from .models import SolverResult, SolverStatus, SolverTask


class SolverBudgetViolation(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class SolverExecution:
    result: SolverResult
    action_count: int
    artifact_bytes: int

    def __post_init__(self) -> None:
        if self.action_count < 0 or self.artifact_bytes < 0:
            raise ValueError("Solver execution usage cannot be negative")


@dataclass(frozen=True, slots=True)
class SolverRunRecord:
    task_id: str
    result: SolverResult
    lease_id: str
    elapsed_seconds: float
    timed_out: bool
    error_type: str | None = None


SolverExecutor = Callable[[SolverTask], Awaitable[SolverExecution]]


class SolverSupervisor:
    """Runs ephemeral Solver tasks with bounded concurrency and guaranteed cleanup."""

    def __init__(
        self,
        owner_id: str,
        lifecycle: SolverLifecycle,
        leases: LeaseRegistry,
        budgets: BudgetLedger,
        *,
        max_concurrency: int,
    ) -> None:
        if not owner_id.strip() or max_concurrency < 1:
            raise ValueError("owner_id and positive max_concurrency are required")
        self.owner_id = owner_id
        self.lifecycle = lifecycle
        self.leases = leases
        self.budgets = budgets
        self._semaphore = asyncio.Semaphore(max_concurrency)

    async def run_many(
        self,
        tasks: tuple[SolverTask, ...],
        executor: SolverExecutor,
    ) -> tuple[SolverRunRecord, ...]:
        if len({task.task_id for task in tasks}) != len(tasks):
            raise ValueError("Solver task IDs must be unique")
        records = await asyncio.gather(*(self.run(task, executor) for task in tasks))
        return tuple(records)

    async def run(self, task: SolverTask, executor: SolverExecutor) -> SolverRunRecord:
        async with self._semaphore:
            return await self._run_bounded(task, executor)

    async def _run_bounded(
        self,
        task: SolverTask,
        executor: SolverExecutor,
    ) -> SolverRunRecord:
        reservation = {
            "actions": task.budget.max_actions,
            "seconds": task.budget.max_seconds,
            "artifact_bytes": task.budget.max_artifact_bytes,
        }
        self.budgets.reserve(task.task_id, reservation)
        lease = None
        try:
            lease = self.leases.acquire(
                task.task_id,
                self.owner_id,
                ttl_seconds=task.budget.max_seconds + 5,
            )
            self.lifecycle.create(task)
            self.lifecycle.activate(task.task_id)
        except Exception:
            self.budgets.release(task.task_id)
            if lease is not None and self.leases.get(lease.lease_id).state is LeaseState.ACTIVE:
                self.leases.release(lease.lease_id, self.owner_id)
            raise
        started = monotonic()
        timed_out = False
        error_type: str | None = None
        try:
            async with asyncio.timeout(task.budget.max_seconds):
                execution = await executor(task)
            self._validate_usage(task, execution)
            result = execution.result
            if result.task_id != task.task_id:
                raise ValueError("Solver result task_id does not match its task")
            elapsed = monotonic() - started
            self.budgets.commit(
                task.task_id,
                actual={
                    "actions": execution.action_count,
                    "seconds": min(math.ceil(elapsed), task.budget.max_seconds),
                    "artifact_bytes": execution.artifact_bytes,
                },
            )
            self.lifecycle.finish(result)
        except TimeoutError:
            elapsed = monotonic() - started
            timed_out = True
            error_type = "TimeoutError"
            result = SolverResult(
                task_id=task.task_id,
                status=SolverStatus.BLOCKED,
                summary="Solver exceeded its execution deadline",
            )
            self.lifecycle.finish(result)
            self.budgets.release(task.task_id)
        except Exception as exc:
            elapsed = monotonic() - started
            error_type = type(exc).__name__
            result = SolverResult(
                task_id=task.task_id,
                status=SolverStatus.BLOCKED,
                summary=f"Solver execution failed: {error_type}",
            )
            self.lifecycle.finish(result)
            self.budgets.release(task.task_id)
        finally:
            current_lease = self.leases.get(lease.lease_id)
            if current_lease.state is LeaseState.ACTIVE:
                self.leases.release(lease.lease_id, self.owner_id)
            self.lifecycle.retire(task.task_id)

        return SolverRunRecord(
            task_id=task.task_id,
            result=result,
            lease_id=lease.lease_id,
            elapsed_seconds=elapsed,
            timed_out=timed_out,
            error_type=error_type,
        )

    @staticmethod
    def _validate_usage(task: SolverTask, execution: SolverExecution) -> None:
        if execution.action_count > task.budget.max_actions:
            raise SolverBudgetViolation("Solver exceeded its action budget")
        if execution.artifact_bytes > task.budget.max_artifact_bytes:
            raise SolverBudgetViolation("Solver exceeded its artifact budget")
        if execution.result.status not in {
            SolverStatus.COMPLETED,
            SolverStatus.BLOCKED,
            SolverStatus.DISPROVED,
        }:
            raise ValueError("Solver executor returned a non-terminal status")
