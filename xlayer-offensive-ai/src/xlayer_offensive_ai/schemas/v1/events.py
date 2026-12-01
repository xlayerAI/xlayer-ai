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
class VersionedEvent:
    mission_id: str
    kind: str
    payload: Mapping[str, Any] = field(default_factory=dict)
    schema_version: int = CURRENT_SCHEMA_VERSION
    event_id: str = field(default_factory=lambda: str(uuid4()))
    occurred_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    idempotency_key: str | None = None
    correlation_id: str | None = None
    causation_id: str | None = None

    def __post_init__(self) -> None:
        validate_envelope(
            schema_version=self.schema_version,
            identifier=self.event_id,
            mission_id=self.mission_id,
        )
        if not self.kind.strip():
            raise ValueError("event kind cannot be empty")
        if self.occurred_at.tzinfo is None:
            raise ValueError("occurred_at must include a timezone")
        object.__setattr__(self, "payload", MappingProxyType(dict(self.payload)))
        object.__setattr__(self, "occurred_at", self.occurred_at.astimezone(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "mission_id": self.mission_id,
            "kind": self.kind,
            "occurred_at": self.occurred_at.isoformat(),
            "idempotency_key": self.idempotency_key,
            "correlation_id": self.correlation_id,
            "causation_id": self.causation_id,
            "payload": dict(self.payload),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VersionedEvent:
        return cls(
            schema_version=int(data["schema_version"]),
            event_id=str(data["event_id"]),
            mission_id=str(data["mission_id"]),
            kind=str(data["kind"]),
            occurred_at=parse_timestamp(str(data["occurred_at"])),
            idempotency_key=(
                str(data["idempotency_key"]) if data.get("idempotency_key") else None
            ),
            correlation_id=(str(data["correlation_id"]) if data.get("correlation_id") else None),
            causation_id=(str(data["causation_id"]) if data.get("causation_id") else None),
            payload=dict(data.get("payload", {})),
        )
