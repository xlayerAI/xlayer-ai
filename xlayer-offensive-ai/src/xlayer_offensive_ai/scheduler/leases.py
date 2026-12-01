from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from threading import RLock
from uuid import uuid4


class LeaseState(StrEnum):
    ACTIVE = "active"
    RELEASED = "released"
    EXPIRED = "expired"


@dataclass(frozen=True, slots=True)
class TaskLease:
    lease_id: str
    task_id: str
    owner_id: str
    expires_at: datetime
    state: LeaseState = LeaseState.ACTIVE


class LeaseRegistry:
    """Single-owner task leases with renewal and deterministic expiry recovery."""

    def __init__(self) -> None:
        self._leases: dict[str, TaskLease] = {}
        self._task_index: dict[str, str] = {}
        self._lock = RLock()

    def acquire(
        self,
        task_id: str,
        owner_id: str,
        *,
        ttl_seconds: int,
        now: datetime | None = None,
    ) -> TaskLease:
        if not task_id.strip() or not owner_id.strip() or ttl_seconds < 1:
            raise ValueError("task_id, owner_id, and a positive TTL are required")
        now = (now or datetime.now(UTC)).astimezone(UTC)
        with self._lock:
            self.expire(now=now)
            current_id = self._task_index.get(task_id)
            if current_id is not None and self._leases[current_id].state is LeaseState.ACTIVE:
                raise ValueError(f"task is already leased: {task_id}")
            lease = TaskLease(
                lease_id=str(uuid4()),
                task_id=task_id,
                owner_id=owner_id,
                expires_at=now + timedelta(seconds=ttl_seconds),
            )
            self._leases[lease.lease_id] = lease
            self._task_index[task_id] = lease.lease_id
            return lease

    def renew(
        self,
        lease_id: str,
        owner_id: str,
        *,
        ttl_seconds: int,
        now: datetime | None = None,
    ) -> TaskLease:
        if ttl_seconds < 1:
            raise ValueError("TTL must be positive")
        now = (now or datetime.now(UTC)).astimezone(UTC)
        with self._lock:
            self.expire(now=now)
            lease = self._leases[lease_id]
            if lease.state is not LeaseState.ACTIVE or lease.owner_id != owner_id:
                raise ValueError("only the active lease owner can renew")
            renewed = replace(lease, expires_at=now + timedelta(seconds=ttl_seconds))
            self._leases[lease_id] = renewed
            return renewed

    def release(self, lease_id: str, owner_id: str) -> TaskLease:
        with self._lock:
            lease = self._leases[lease_id]
            if lease.state is not LeaseState.ACTIVE or lease.owner_id != owner_id:
                raise ValueError("only the active lease owner can release")
            released = replace(lease, state=LeaseState.RELEASED)
            self._leases[lease_id] = released
            self._task_index.pop(lease.task_id, None)
            return released

    def expire(self, *, now: datetime | None = None) -> tuple[TaskLease, ...]:
        now = (now or datetime.now(UTC)).astimezone(UTC)
        expired = []
        with self._lock:
            for lease_id, lease in tuple(self._leases.items()):
                if lease.state is LeaseState.ACTIVE and lease.expires_at <= now:
                    updated = replace(lease, state=LeaseState.EXPIRED)
                    self._leases[lease_id] = updated
                    self._task_index.pop(lease.task_id, None)
                    expired.append(updated)
        return tuple(sorted(expired, key=lambda item: item.lease_id))

    def get(self, lease_id: str) -> TaskLease:
        with self._lock:
            return self._leases[lease_id]
