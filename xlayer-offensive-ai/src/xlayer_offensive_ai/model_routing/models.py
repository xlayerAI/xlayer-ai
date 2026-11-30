from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType


class ModelRole(StrEnum):
    PLANNER = "planner"
    REASONER = "reasoner"
    EXECUTOR = "executor"
    VALIDATOR_REVIEWER = "validator_reviewer"
    SUMMARIZER = "summarizer"


@dataclass(frozen=True, slots=True)
class ModelDescriptor:
    model_id: str
    provider: str
    roles: frozenset[ModelRole]
    capabilities: frozenset[str]
    context_window: int
    supports_tools: bool
    enabled: bool = True

    def __post_init__(self) -> None:
        if self.context_window < 1:
            raise ValueError("context window must be positive")


@dataclass(frozen=True, slots=True)
class RoutingPolicy:
    preferred_by_role: Mapping[ModelRole, str] = field(default_factory=dict)
    fallbacks_by_role: Mapping[ModelRole, tuple[str, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "preferred_by_role", MappingProxyType(dict(self.preferred_by_role))
        )
        object.__setattr__(
            self, "fallbacks_by_role", MappingProxyType(dict(self.fallbacks_by_role))
        )


@dataclass(frozen=True, slots=True)
class RouteRequest:
    role: ModelRole
    required_capabilities: frozenset[str] = frozenset()
    minimum_context: int = 1
    requires_tools: bool = False


@dataclass(frozen=True, slots=True)
class RouteSelection:
    model_id: str
    role: ModelRole
    reason: str
    fallback_rank: int
