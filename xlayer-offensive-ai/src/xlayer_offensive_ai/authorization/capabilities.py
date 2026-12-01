from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

from ..domain import ScopePolicy
from ..schemas.v1.common import canonical_json, parse_timestamp


class CapabilityTokenError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class CapabilityClaims:
    mission_id: str
    task_id: str
    capabilities: frozenset[str]
    scope_policy_fingerprint: str
    issued_at: datetime
    expires_at: datetime
    token_id: str = field(default_factory=lambda: str(uuid4()))

    def __post_init__(self) -> None:
        if not all(
            value.strip()
            for value in (
                self.mission_id,
                self.task_id,
                self.scope_policy_fingerprint,
                self.token_id,
            )
        ):
            raise ValueError("capability claim identifiers cannot be empty")
        if not self.capabilities or any(not item.strip() for item in self.capabilities):
            raise ValueError("at least one non-empty capability is required")
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("capability timestamps must include a timezone")
        if self.expires_at <= self.issued_at:
            raise ValueError("capability token must expire after it is issued")

    def to_dict(self) -> dict[str, object]:
        return {
            "token_id": self.token_id,
            "mission_id": self.mission_id,
            "task_id": self.task_id,
            "capabilities": sorted(self.capabilities),
            "scope_policy_fingerprint": self.scope_policy_fingerprint,
            "issued_at": self.issued_at.astimezone(UTC).isoformat(),
            "expires_at": self.expires_at.astimezone(UTC).isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> CapabilityClaims:
        raw_capabilities = data["capabilities"]
        if not isinstance(raw_capabilities, list):
            raise CapabilityTokenError("capabilities claim must be an array")
        return cls(
            token_id=str(data["token_id"]),
            mission_id=str(data["mission_id"]),
            task_id=str(data["task_id"]),
            capabilities=frozenset(str(item) for item in raw_capabilities),
            scope_policy_fingerprint=str(data["scope_policy_fingerprint"]),
            issued_at=parse_timestamp(str(data["issued_at"])),
            expires_at=parse_timestamp(str(data["expires_at"])),
        )


class CapabilityTokenIssuer:
    """HMAC signer/verifier for compact control-plane capability tokens."""

    def __init__(self, secret: bytes) -> None:
        if len(secret) < 32:
            raise ValueError("capability signing secret must contain at least 32 bytes")
        self._secret = secret

    def issue(self, claims: CapabilityClaims) -> str:
        body = self._encode(canonical_json(claims.to_dict()).encode())
        signature = hmac.new(self._secret, body.encode(), hashlib.sha256).digest()
        return f"{body}.{self._encode(signature)}"

    def verify(self, token: str, *, now: datetime | None = None) -> CapabilityClaims:
        try:
            body, encoded_signature = token.split(".", maxsplit=1)
            supplied_signature = self._decode(encoded_signature)
        except (ValueError, UnicodeError) as exc:
            raise CapabilityTokenError("malformed capability token") from exc
        expected_signature = hmac.new(self._secret, body.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected_signature, supplied_signature):
            raise CapabilityTokenError("invalid capability token signature")
        try:
            data = json.loads(self._decode(body))
            if not isinstance(data, dict):
                raise CapabilityTokenError("capability token body must be an object")
            claims = CapabilityClaims.from_dict(data)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            if isinstance(exc, CapabilityTokenError):
                raise
            raise CapabilityTokenError("invalid capability token claims") from exc
        now = (now or datetime.now(UTC)).astimezone(UTC)
        if now < claims.issued_at:
            raise CapabilityTokenError("capability token is not active yet")
        if now >= claims.expires_at:
            raise CapabilityTokenError("capability token has expired")
        return claims

    @staticmethod
    def _encode(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    @staticmethod
    def _decode(value: str) -> bytes:
        padding = "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(value + padding)


def scope_policy_fingerprint(policy: ScopePolicy) -> str:
    state = {
        "name": policy.name,
        "allowed_hosts": list(policy.allowed_hosts),
        "allowed_ports": list(policy.allowed_ports),
        "allowed_schemes": list(policy.allowed_schemes),
        "allow_private_networks": policy.allow_private_networks,
        "max_requests": policy.max_requests,
    }
    return hashlib.sha256(canonical_json(state).encode()).hexdigest()
