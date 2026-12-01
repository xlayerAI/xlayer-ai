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
class CommandEnvelope:
    mission_id: str
    kind: str
    capability: str
    payload: Mapping[str, Any] = field(default_factory=dict)
    expected_graph_revision: int | None = None
    schema_version: int = CURRENT_SCHEMA_VERSION
    command_id: str = field(default_factory=lambda: str(uuid4()))
    idempotency_key: str = field(default_factory=lambda: str(uuid4()))
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        validate_envelope(
            schema_version=self.schema_version,
            identifier=self.command_id,
            mission_id=self.mission_id,
        )
        if not self.kind.strip() or not self.capability.strip():
            raise ValueError("command kind and capability cannot be empty")
        if self.expected_graph_revision is not None and self.expected_graph_revision < 0:
            raise ValueError("expected_graph_revision cannot be negative")
        if not self.idempotency_key.strip():
            raise ValueError("idempotency_key cannot be empty")
        if self.created_at.tzinfo is None:
            raise ValueError("created_at must include a timezone")
        object.__setattr__(self, "payload", MappingProxyType(dict(self.payload)))
        object.__setattr__(self, "created_at", self.created_at.astimezone(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "command_id": self.command_id,
            "mission_id": self.mission_id,
            "kind": self.kind,
            "capability": self.capability,
            "expected_graph_revision": self.expected_graph_revision,
            "idempotency_key": self.idempotency_key,
            "created_at": self.created_at.isoformat(),
            "payload": dict(self.payload),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CommandEnvelope:
        revision = data.get("expected_graph_revision")
        return cls(
            schema_version=int(data["schema_version"]),
            command_id=str(data["command_id"]),
            mission_id=str(data["mission_id"]),
            kind=str(data["kind"]),
            capability=str(data["capability"]),
            expected_graph_revision=int(revision) if revision is not None else None,
            idempotency_key=str(data["idempotency_key"]),
            created_at=parse_timestamp(str(data["created_at"])),
            payload=dict(data.get("payload", {})),
        )
