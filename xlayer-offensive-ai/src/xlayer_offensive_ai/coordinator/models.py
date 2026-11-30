from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from uuid import uuid4


class MissionStatus(StrEnum):
    CREATED = "created"
    ACTIVE = "active"
    PAUSED = "paused"
    VALIDATING = "validating"
    COMPLETED = "completed"
    FAILED = "failed"
    STOPPED = "stopped"


class DecisionKind(StrEnum):
    SPAWN_SOLVER = "spawn_solver"
    RETIRE_SOLVER = "retire_solver"
    PROVISION_ATTACK_MACHINE = "provision_attack_machine"
    ROUTE_MODEL = "route_model"
    REQUEST_VALIDATION = "request_validation"
    REPLAN = "replan"
    STOP = "stop"


@dataclass(frozen=True, slots=True)
class CoordinatorDecision:
    kind: DecisionKind
    reason: str
    inputs: Mapping[str, Any] = field(default_factory=dict)
    decision_id: str = field(default_factory=lambda: str(uuid4()))
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        object.__setattr__(self, "inputs", MappingProxyType(dict(self.inputs)))


@dataclass(frozen=True, slots=True)
class GlobalViewSnapshot:
    mission_id: str
    engagement_id: str
    status: MissionStatus
    asset_graph_revision: int
    exploration_graph_revision: int
    active_solver_ids: tuple[str, ...]
    microvm_leases: tuple[str, ...]
    browser_contexts: tuple[str, ...]
    model_assignments: Mapping[str, str]
    remaining_budgets: Mapping[str, int]
    unresolved_hypotheses: tuple[str, ...]
    validation_queue: tuple[str, ...]
    recorded_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "model_assignments", MappingProxyType(dict(self.model_assignments))
        )
        object.__setattr__(
            self, "remaining_budgets", MappingProxyType(dict(self.remaining_budgets))
        )
