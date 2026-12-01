from __future__ import annotations

from collections.abc import Mapping
from threading import RLock


class BudgetExceededError(RuntimeError):
    pass


class BudgetLedger:
    """Atomic multi-resource reservations for concurrent Solver dispatch."""

    def __init__(self, limits: Mapping[str, int]) -> None:
        if not limits or any(value < 0 for value in limits.values()):
            raise ValueError("budget limits must be non-negative and non-empty")
        self._limits = dict(limits)
        self._spent = {name: 0 for name in limits}
        self._reservations: dict[str, dict[str, int]] = {}
        self._lock = RLock()

    def reserve(self, task_id: str, amounts: Mapping[str, int]) -> None:
        if not task_id.strip() or not amounts:
            raise ValueError("task_id and reservation amounts are required")
        if any(value < 1 for value in amounts.values()):
            raise ValueError("reserved amounts must be positive")
        unknown = set(amounts) - self._limits.keys()
        if unknown:
            raise KeyError(f"unknown budgets: {sorted(unknown)}")
        with self._lock:
            existing = self._reservations.get(task_id)
            if existing is not None:
                if existing != dict(amounts):
                    raise ValueError("task already has a different budget reservation")
                return
            reserved = self._reserved_totals()
            exhausted = [
                name
                for name, amount in amounts.items()
                if self._spent[name] + reserved[name] + amount > self._limits[name]
            ]
            if exhausted:
                raise BudgetExceededError(f"budget reservation exceeds: {sorted(exhausted)}")
            self._reservations[task_id] = dict(amounts)

    def commit(self, task_id: str, *, actual: Mapping[str, int] | None = None) -> None:
        with self._lock:
            reserved = self._reservations[task_id]
            consumption = dict(actual) if actual is not None else reserved
            unknown = set(consumption) - reserved.keys()
            if unknown:
                raise ValueError(
                    f"actual consumption includes unreserved budgets: {sorted(unknown)}"
                )
            if any(value < 0 for value in consumption.values()):
                raise ValueError("actual consumption cannot be negative")
            for name, amount in consumption.items():
                if amount > reserved[name]:
                    raise BudgetExceededError(f"actual {name!r} consumption exceeds reservation")
            self._reservations.pop(task_id)
            for name, amount in consumption.items():
                self._spent[name] += amount

    def release(self, task_id: str) -> None:
        with self._lock:
            self._reservations.pop(task_id, None)

    def remaining(self, name: str) -> int:
        with self._lock:
            reserved = self._reserved_totals()[name]
            return self._limits[name] - self._spent[name] - reserved

    def snapshot(self) -> dict[str, dict[str, int]]:
        with self._lock:
            reserved = self._reserved_totals()
            return {
                name: {
                    "limit": self._limits[name],
                    "spent": self._spent[name],
                    "reserved": reserved[name],
                    "remaining": self._limits[name] - self._spent[name] - reserved[name],
                }
                for name in sorted(self._limits)
            }

    def _reserved_totals(self) -> dict[str, int]:
        totals = {name: 0 for name in self._limits}
        for reservation in self._reservations.values():
            for name, amount in reservation.items():
                totals[name] += amount
        return totals
