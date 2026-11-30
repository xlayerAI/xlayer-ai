from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any


@dataclass(frozen=True, slots=True)
class CapturePolicy:
    capture_network: bool = True
    capture_console: bool = True
    capture_dom_snapshots: bool = True
    capture_storage_diffs: bool = True
    capture_screenshots: bool = True


@dataclass(frozen=True, slots=True)
class BrowserContextSpec:
    context_id: str
    task_id: str
    allowed_origins: tuple[str, ...]
    identity_ref: str | None
    capture: CapturePolicy = field(default_factory=CapturePolicy)

    def __post_init__(self) -> None:
        if not self.allowed_origins:
            raise ValueError("a browser context requires at least one authorized origin")


@dataclass(frozen=True, slots=True)
class BrowserStateDelta:
    before_ref: str
    after_ref: str
    changes: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "changes", MappingProxyType(dict(self.changes)))


@dataclass(frozen=True, slots=True)
class BrowserObservation:
    context_id: str
    url: str
    title: str
    network_artifact_refs: tuple[str, ...]
    screenshot_ref: str | None
    state_delta: BrowserStateDelta | None
    replay_trace_ref: str | None
