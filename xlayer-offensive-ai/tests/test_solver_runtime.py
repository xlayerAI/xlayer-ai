from __future__ import annotations

import asyncio

from xlayer_offensive_ai.scheduler import BudgetLedger, LeaseRegistry, LeaseState
from xlayer_offensive_ai.solvers import (
    SolverBudget,
    SolverExecution,
    SolverLifecycle,
    SolverResult,
    SolverStatus,
    SolverSupervisor,
    SolverTask,
)


def task(task_id: str, *, max_actions: int = 3, max_seconds: int = 2) -> SolverTask:
    return SolverTask(
        task_id=task_id,
        parent_hypothesis_id="hypothesis-1",
        objective="collect a bounded observation",
        capability="browser.observe",
        context_refs=("asset-1",),
        evidence_predicates=("before", "after"),
        budget=SolverBudget(
            max_actions=max_actions,
            max_seconds=max_seconds,
            max_artifact_bytes=100,
        ),
    )


def supervisor(*, max_concurrency: int = 2) -> tuple[
    SolverSupervisor,
    SolverLifecycle,
    LeaseRegistry,
    BudgetLedger,
]:
    lifecycle = SolverLifecycle()
    leases = LeaseRegistry()
    budgets = BudgetLedger({"actions": 20, "seconds": 20, "artifact_bytes": 1000})
    return (
        SolverSupervisor(
            "solver-supervisor",
            lifecycle,
            leases,
            budgets,
            max_concurrency=max_concurrency,
        ),
        lifecycle,
        leases,
        budgets,
    )


async def test_solver_supervisor_commits_usage_and_retires_task() -> None:
    runtime, lifecycle, leases, budgets = supervisor()

    async def execute(item: SolverTask) -> SolverExecution:
        return SolverExecution(
            result=SolverResult(item.task_id, SolverStatus.COMPLETED, "evidence captured"),
            action_count=2,
            artifact_bytes=40,
        )

    record = await runtime.run(task("task-1"), execute)

    assert record.result.status is SolverStatus.COMPLETED
    assert lifecycle.status("task-1") is SolverStatus.RETIRED
    assert leases.get(record.lease_id).state is LeaseState.RELEASED
    assert budgets.snapshot()["actions"]["spent"] == 2
    assert budgets.snapshot()["artifact_bytes"]["spent"] == 40


async def test_solver_supervisor_blocks_budget_violation_and_releases_reservation() -> None:
    runtime, lifecycle, leases, budgets = supervisor()

    async def overuse(item: SolverTask) -> SolverExecution:
        return SolverExecution(
            result=SolverResult(item.task_id, SolverStatus.COMPLETED, "too much work"),
            action_count=10,
            artifact_bytes=1,
        )

    record = await runtime.run(task("task-1", max_actions=2), overuse)

    assert record.result.status is SolverStatus.BLOCKED
    assert record.error_type == "SolverBudgetViolation"
    assert lifecycle.status("task-1") is SolverStatus.RETIRED
    assert leases.get(record.lease_id).state is LeaseState.RELEASED
    assert budgets.snapshot()["actions"]["reserved"] == 0
    assert budgets.snapshot()["actions"]["spent"] == 0


async def test_solver_supervisor_times_out_and_cleans_up() -> None:
    runtime, lifecycle, leases, budgets = supervisor()

    async def stall(item: SolverTask) -> SolverExecution:
        await asyncio.sleep(2)
        return SolverExecution(
            result=SolverResult(item.task_id, SolverStatus.COMPLETED, "late"),
            action_count=1,
            artifact_bytes=1,
        )

    record = await runtime.run(task("task-1", max_seconds=1), stall)

    assert record.timed_out
    assert record.result.status is SolverStatus.BLOCKED
    assert lifecycle.status("task-1") is SolverStatus.RETIRED
    assert leases.get(record.lease_id).state is LeaseState.RELEASED
    assert budgets.snapshot()["seconds"]["reserved"] == 0


async def test_solver_supervisor_enforces_concurrency_limit() -> None:
    runtime, _, _, _ = supervisor(max_concurrency=2)
    active = 0
    peak = 0

    async def execute(item: SolverTask) -> SolverExecution:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1
        return SolverExecution(
            result=SolverResult(item.task_id, SolverStatus.COMPLETED, "done"),
            action_count=1,
            artifact_bytes=1,
        )

    records = await runtime.run_many(
        tuple(task(f"task-{index}") for index in range(5)),
        execute,
    )

    assert peak == 2
    assert len(records) == 5
    assert all(record.result.status is SolverStatus.COMPLETED for record in records)
