from __future__ import annotations

from datetime import UTC, datetime, timedelta

from xlayer_offensive_ai.model_routing import (
    ModelCallRecord,
    ModelDescriptor,
    ModelRole,
    ModelRouter,
    ModelTelemetryRegistry,
    RouteRequest,
    RoutingPolicy,
)


def model(model_id: str) -> ModelDescriptor:
    return ModelDescriptor(
        model_id=model_id,
        provider="test-provider",
        roles=frozenset({ModelRole.PLANNER}),
        capabilities=frozenset({"graph_reasoning"}),
        context_window=128_000,
        supports_tools=True,
    )


def record(model_id: str, success: bool, recorded_at: datetime) -> ModelCallRecord:
    return ModelCallRecord(
        model_id=model_id,
        role=ModelRole.PLANNER,
        success=success,
        latency_ms=250,
        input_tokens=100,
        output_tokens=50,
        cost_usd=0.01,
        recorded_at=recorded_at,
    )


def test_router_uses_fallback_while_primary_circuit_is_open() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    clock = [now]
    telemetry = ModelTelemetryRegistry(failure_threshold=2, cooldown_seconds=30)
    telemetry.record(record("primary", False, now))
    telemetry.record(record("primary", False, now))
    router = ModelRouter(
        (model("primary"), model("fallback")),
        RoutingPolicy(
            preferred_by_role={ModelRole.PLANNER: "primary"},
            fallbacks_by_role={ModelRole.PLANNER: ("fallback",)},
        ),
        availability=lambda model_id: telemetry.is_available(model_id, now=clock[0]),
    )
    request = RouteRequest(
        role=ModelRole.PLANNER,
        required_capabilities=frozenset({"graph_reasoning"}),
        minimum_context=32_000,
        requires_tools=True,
    )

    fallback = router.select(request)
    clock[0] = now + timedelta(seconds=31)
    recovered = router.select(request)

    assert fallback.model_id == "fallback"
    assert recovered.model_id == "primary"


def test_model_telemetry_aggregates_quality_latency_tokens_and_cost() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    telemetry = ModelTelemetryRegistry(failure_threshold=3)
    telemetry.record(record("model-1", True, now))
    telemetry.record(record("model-1", False, now))

    summary = telemetry.summary("model-1", now=now)

    assert summary.calls == 2
    assert summary.successes == 1
    assert summary.success_rate == 0.5
    assert summary.average_latency_ms == 250
    assert summary.input_tokens == 200
    assert summary.output_tokens == 100
    assert summary.total_cost_usd == 0.02
    assert not summary.circuit_open


def test_success_closes_model_circuit_early() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    telemetry = ModelTelemetryRegistry(failure_threshold=1, cooldown_seconds=60)
    telemetry.record(record("model-1", False, now))
    assert not telemetry.is_available("model-1", now=now)

    telemetry.record(record("model-1", True, now + timedelta(seconds=1)))

    assert telemetry.is_available("model-1", now=now + timedelta(seconds=1))
