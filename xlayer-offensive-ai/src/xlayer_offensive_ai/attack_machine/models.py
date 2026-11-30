from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any


class ExecutionStatus(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DENIED = "denied"
    TIMED_OUT = "timed_out"


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    request_id: str
    solver_task_id: str
    scope_decision_id: str
    microvm_lease_id: str
    capability: str
    experiment_ref: str
    parameters: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.scope_decision_id:
            raise ValueError("execution requires an authorization decision")
        object.__setattr__(self, "parameters", MappingProxyType(dict(self.parameters)))


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    request_id: str
    status: ExecutionStatus
    exit_code: int | None
    artifact_refs: tuple[str, ...]
    observation_refs: tuple[str, ...]
    state_delta_ref: str | None
    cleanup_verified: bool
