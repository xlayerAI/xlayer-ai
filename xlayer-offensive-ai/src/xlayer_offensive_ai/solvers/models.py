from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any


class SolverStatus(StrEnum):
    REQUESTED = "requested"
    ACTIVE = "active"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    DISPROVED = "disproved"
    RETIRED = "retired"


@dataclass(frozen=True, slots=True)
class SolverBudget:
    max_actions: int
    max_seconds: int
    max_artifact_bytes: int

    def __post_init__(self) -> None:
        if min(self.max_actions, self.max_seconds, self.max_artifact_bytes) < 1:
            raise ValueError("all Solver budget values must be positive")


@dataclass(frozen=True, slots=True)
class SolverTask:
    task_id: str
    parent_hypothesis_id: str
    objective: str
    capability: str
    context_refs: tuple[str, ...]
    evidence_predicates: tuple[str, ...]
    budget: SolverBudget


@dataclass(frozen=True, slots=True)
class SolverResult:
    task_id: str
    status: SolverStatus
    summary: str
    evidence_ids: tuple[str, ...] = ()
    state_delta: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "state_delta", MappingProxyType(dict(self.state_delta)))
