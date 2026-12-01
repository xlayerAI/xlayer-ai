from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import RLock

from .models import ModelRole


@dataclass(frozen=True, slots=True)
class ModelCallRecord:
    model_id: str
    role: ModelRole
    success: bool
    latency_ms: float
    input_tokens: int
    output_tokens: int
    cost_usd: float
    recorded_at: datetime

    def __post_init__(self) -> None:
        if not self.model_id.strip():
            raise ValueError("model_id cannot be empty")
        if min(
            self.latency_ms,
            self.input_tokens,
            self.output_tokens,
            self.cost_usd,
        ) < 0:
            raise ValueError("model telemetry measurements cannot be negative")
        if self.recorded_at.tzinfo is None:
            raise ValueError("recorded_at must include a timezone")


@dataclass(frozen=True, slots=True)
class ModelTelemetrySummary:
    model_id: str
    calls: int
    successes: int
    success_rate: float
    average_latency_ms: float
    input_tokens: int
    output_tokens: int
    total_cost_usd: float
    circuit_open: bool


class ModelTelemetryRegistry:
    """Bounded routing telemetry plus a consecutive-failure circuit breaker."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_seconds: int = 30,
        max_records_per_model: int = 1000,
    ) -> None:
        if min(failure_threshold, cooldown_seconds, max_records_per_model) < 1:
            raise ValueError("telemetry limits must be positive")
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self.max_records_per_model = max_records_per_model
        self._records: dict[str, list[ModelCallRecord]] = {}
        self._consecutive_failures: dict[str, int] = {}
        self._circuit_open_until: dict[str, datetime] = {}
        self._lock = RLock()

    def record(self, record: ModelCallRecord) -> None:
        with self._lock:
            records = self._records.setdefault(record.model_id, [])
            records.append(record)
            if len(records) > self.max_records_per_model:
                del records[: len(records) - self.max_records_per_model]
            if record.success:
                self._consecutive_failures[record.model_id] = 0
                self._circuit_open_until.pop(record.model_id, None)
                return
            failures = self._consecutive_failures.get(record.model_id, 0) + 1
            self._consecutive_failures[record.model_id] = failures
            if failures >= self.failure_threshold:
                self._circuit_open_until[record.model_id] = record.recorded_at.astimezone(
                    UTC
                ) + timedelta(seconds=self.cooldown_seconds)

    def is_available(self, model_id: str, *, now: datetime | None = None) -> bool:
        now = (now or datetime.now(UTC)).astimezone(UTC)
        with self._lock:
            open_until = self._circuit_open_until.get(model_id)
            if open_until is None:
                return True
            if now >= open_until:
                self._circuit_open_until.pop(model_id, None)
                self._consecutive_failures[model_id] = 0
                return True
            return False

    def summary(
        self,
        model_id: str,
        *,
        now: datetime | None = None,
    ) -> ModelTelemetrySummary:
        with self._lock:
            records = tuple(self._records.get(model_id, ()))
        calls = len(records)
        successes = sum(record.success for record in records)
        return ModelTelemetrySummary(
            model_id=model_id,
            calls=calls,
            successes=successes,
            success_rate=(successes / calls if calls else 1.0),
            average_latency_ms=(
                sum(record.latency_ms for record in records) / calls if calls else 0.0
            ),
            input_tokens=sum(record.input_tokens for record in records),
            output_tokens=sum(record.output_tokens for record in records),
            total_cost_usd=sum(record.cost_usd for record in records),
            circuit_open=not self.is_available(model_id, now=now),
        )
