from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any
from uuid import uuid4

from ..envelope import CURRENT_SCHEMA_VERSION
from .common import parse_timestamp, validate_envelope


@dataclass(frozen=True, slots=True)
class ObservationEnvelope:
    mission_id: str
    source: str
    summary: str
    evidence_refs: tuple[str, ...] = ()
    state_delta: Mapping[str, Any] = field(default_factory=dict)
    schema_version: int = CURRENT_SCHEMA_VERSION
    observation_id: str = field(default_factory=lambda: str(uuid4()))
    task_id: str | None = None
    recorded_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        validate_envelope(
            schema_version=self.schema_version,
            identifier=self.observation_id,
            mission_id=self.mission_id,
        )
        if not self.source.strip() or not self.summary.strip():
            raise ValueError("observation source and summary cannot be empty")
        if self.recorded_at.tzinfo is None:
            raise ValueError("recorded_at must include a timezone")
        object.__setattr__(self, "state_delta", MappingProxyType(dict(self.state_delta)))
        object.__setattr__(self, "recorded_at", self.recorded_at.astimezone(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "observation_id": self.observation_id,
            "mission_id": self.mission_id,
            "task_id": self.task_id,
            "source": self.source,
            "summary": self.summary,
            "evidence_refs": list(self.evidence_refs),
            "state_delta": dict(self.state_delta),
            "recorded_at": self.recorded_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ObservationEnvelope:
        return cls(
            schema_version=int(data["schema_version"]),
            observation_id=str(data["observation_id"]),
            mission_id=str(data["mission_id"]),
            task_id=str(data["task_id"]) if data.get("task_id") else None,
            source=str(data["source"]),
            summary=str(data["summary"]),
            evidence_refs=tuple(str(item) for item in data.get("evidence_refs", ())),
            state_delta=dict(data.get("state_delta", {})),
            recorded_at=parse_timestamp(str(data["recorded_at"])),
        )
