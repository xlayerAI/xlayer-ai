from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4


class EventKind(StrEnum):
    TASK_CREATED = "task.created"
    SCOPE_AUTHORIZED = "scope.authorized"
    SCOPE_DENIED = "scope.denied"
    WORKER_STARTED = "worker.started"
    OBSERVATION_RECORDED = "observation.recorded"
    TASK_COMPLETED = "task.completed"
    TASK_FAILED = "task.failed"


@dataclass(frozen=True, slots=True)
class ScopePolicy:
    name: str
    allowed_hosts: tuple[str, ...]
    allowed_ports: tuple[int, ...]
    allowed_schemes: tuple[str, ...] = ("https",)
    allow_private_networks: bool = False
    max_requests: int = 10


@dataclass(frozen=True, slots=True)
class Target:
    url: str


@dataclass(frozen=True, slots=True)
class Observation:
    worker: str
    target: str
    summary: str
    evidence: dict[str, Any]
    request_count: int = 0


@dataclass(frozen=True, slots=True)
class Event:
    kind: EventKind
    task_id: str
    payload: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid4()))
    occurred_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "kind": self.kind,
            "task_id": self.task_id,
            "occurred_at": self.occurred_at.isoformat(),
            "payload": self.payload,
        }
