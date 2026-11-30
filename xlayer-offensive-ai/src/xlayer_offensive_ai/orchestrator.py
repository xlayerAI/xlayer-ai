from __future__ import annotations

from uuid import uuid4

from .domain import Event, EventKind, Observation, ScopePolicy, Target
from .event_bus import EventBus
from .scope import ScopeEngine
from .workers.base import Worker


class ScopeDeniedError(PermissionError):
    pass


class BudgetExceededError(RuntimeError):
    pass


class Coordinator:
    """Central coordinator for deterministic scope checks and ephemeral worker dispatch."""

    def __init__(
        self,
        policy: ScopePolicy,
        workers: tuple[Worker, ...],
        event_bus: EventBus | None = None,
    ) -> None:
        self.policy = policy
        self.workers = workers
        self.event_bus = event_bus or EventBus()
        self.scope = ScopeEngine(policy)

    async def run(self, target: Target) -> tuple[Observation, ...]:
        task_id = str(uuid4())
        await self._emit(EventKind.TASK_CREATED, task_id, {"target": target.url})

        decision = self.scope.evaluate(target)
        if not decision.allowed:
            await self._emit(EventKind.SCOPE_DENIED, task_id, {"reason": decision.reason})
            raise ScopeDeniedError(decision.reason)

        await self._emit(
            EventKind.SCOPE_AUTHORIZED,
            task_id,
            {"policy": self.policy.name, "reason": decision.reason},
        )

        observations: list[Observation] = []
        used_requests = 0
        try:
            for worker in self.workers:
                if used_requests >= self.policy.max_requests:
                    raise BudgetExceededError("request budget exhausted before worker dispatch")
                await self._emit(EventKind.WORKER_STARTED, task_id, {"worker": worker.name})
                observation = await worker.execute(target)
                used_requests += observation.request_count
                if used_requests > self.policy.max_requests:
                    raise BudgetExceededError("worker exceeded the engagement request budget")
                observations.append(observation)
                await self._emit(
                    EventKind.OBSERVATION_RECORDED,
                    task_id,
                    {
                        "worker": observation.worker,
                        "summary": observation.summary,
                        "evidence": observation.evidence,
                        "request_count": observation.request_count,
                    },
                )
        except Exception as exc:
            await self._emit(EventKind.TASK_FAILED, task_id, {"error": str(exc)})
            raise

        await self._emit(
            EventKind.TASK_COMPLETED,
            task_id,
            {"observations": len(observations), "requests": used_requests},
        )
        return tuple(observations)

    async def _emit(self, kind: EventKind, task_id: str, payload: dict) -> None:
        await self.event_bus.publish(Event(kind=kind, task_id=task_id, payload=payload))
