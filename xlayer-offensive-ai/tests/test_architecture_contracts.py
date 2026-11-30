import pytest

from xlayer_offensive_ai.coordinator import CoordinatorGlobalView, MissionStatus
from xlayer_offensive_ai.graphs import (
    AssetEntity,
    DualGraphMemory,
    EvidenceRef,
    Hypothesis,
    HypothesisStatus,
)
from xlayer_offensive_ai.microvm import (
    MicroVMLease,
    MicroVMLifecycle,
    MicroVMLimits,
    MicroVMState,
)
from xlayer_offensive_ai.model_routing import (
    ModelDescriptor,
    ModelRole,
    ModelRouter,
    RouteRequest,
    RoutingPolicy,
)
from xlayer_offensive_ai.solvers import (
    SolverBudget,
    SolverLifecycle,
    SolverResult,
    SolverStatus,
    SolverTask,
)
from xlayer_offensive_ai.validation import (
    EvidenceBundle,
    ProofGate,
    ValidationVerdict,
    VerdictKind,
)


def test_coordinator_global_view_is_sorted_and_immutable() -> None:
    view = CoordinatorGlobalView("mission-1", "engagement-1")
    view.set_status(MissionStatus.ACTIVE)
    view.record_graph_revisions(asset=2, exploration=3)
    view.add_solver("solver-b")
    view.add_solver("solver-a")
    view.assign_model("planner", "model-primary")
    view.set_budget("requests", 12)

    snapshot = view.snapshot()

    assert snapshot.status is MissionStatus.ACTIVE
    assert snapshot.active_solver_ids == ("solver-a", "solver-b")
    assert snapshot.model_assignments["planner"] == "model-primary"

    with pytest.raises(TypeError):
        snapshot.model_assignments["planner"] = "changed"  # type: ignore[index]


def test_coordinator_rejects_graph_revision_rollback() -> None:
    view = CoordinatorGlobalView("mission-1", "engagement-1")
    view.record_graph_revisions(asset=4, exploration=7)

    with pytest.raises(ValueError, match="cannot move backwards"):
        view.record_graph_revisions(asset=3, exploration=7)


def test_dual_graph_keeps_hypotheses_separate_from_assets() -> None:
    memory = DualGraphMemory()
    evidence = EvidenceRef("evidence-1", "artifact://response", "abc123", "browser")
    memory.add_evidence(evidence)
    memory.upsert_asset(
        AssetEntity(
            entity_id="route-1",
            kind="route",
            attributes={"path": "/account"},
            evidence_ids=(evidence.evidence_id,),
        )
    )
    memory.add_hypothesis(
        Hypothesis(
            hypothesis_id="hypothesis-1",
            statement="authorization boundary may be inconsistent",
            target_entity_ids=("route-1",),
            confidence=0.4,
        )
    )

    updated = memory.resolve_hypothesis(
        "hypothesis-1",
        status=HypothesisStatus.REJECTED,
        confidence=0.05,
        contradicting_evidence_ids=("evidence-1",),
    )

    assert updated.status is HypothesisStatus.REJECTED
    assert memory.asset("route-1").attributes["path"] == "/account"
    assert memory.open_hypotheses() == ()
    assert memory.asset_revision == 1
    assert memory.exploration_revision == 2


def solver_task() -> SolverTask:
    return SolverTask(
        task_id="solver-task-1",
        parent_hypothesis_id="hypothesis-1",
        objective="collect a bounded state-difference observation",
        capability="browser.observe",
        context_refs=("route-1",),
        evidence_predicates=("before_state", "after_state"),
        budget=SolverBudget(max_actions=5, max_seconds=60, max_artifact_bytes=1024),
    )


def test_solver_lifecycle_requires_completion_before_retirement() -> None:
    lifecycle = SolverLifecycle()
    task = solver_task()
    lifecycle.create(task)

    with pytest.raises(ValueError, match="cannot retire"):
        lifecycle.retire(task.task_id)

    lifecycle.activate(task.task_id)
    lifecycle.finish(
        SolverResult(
            task_id=task.task_id,
            status=SolverStatus.COMPLETED,
            summary="state difference captured",
            evidence_ids=("evidence-1",),
        )
    )
    lifecycle.retire(task.task_id)

    assert lifecycle.status(task.task_id) is SolverStatus.RETIRED


def test_microvm_requires_artifact_manifest_before_sealing() -> None:
    lifecycle = MicroVMLifecycle()
    lease = MicroVMLease(
        lease_id="lease-1",
        task_id="solver-task-1",
        image_digest="sha256:image",
        policy_token_ref="policy-token-1",
        limits=MicroVMLimits(vcpu=1, memory_mib=512, timeout_seconds=60, disk_mib=256),
    )
    lease = lifecycle.transition(lease, MicroVMState.PROVISIONING)
    lease = lifecycle.transition(lease, MicroVMState.READY)
    lease = lifecycle.transition(lease, MicroVMState.BUSY)

    with pytest.raises(ValueError, match="artifact manifest"):
        lifecycle.transition(lease, MicroVMState.SEALED)

    lease = lifecycle.transition(
        lease, MicroVMState.SEALED, artifact_manifest_ref="artifact://manifest-1"
    )
    lease = lifecycle.transition(lease, MicroVMState.DESTROYED)

    assert lease.state is MicroVMState.DESTROYED


def model(
    model_id: str,
    *,
    roles: frozenset[ModelRole],
    capabilities: frozenset[str],
) -> ModelDescriptor:
    return ModelDescriptor(
        model_id=model_id,
        provider="test-provider",
        roles=roles,
        capabilities=capabilities,
        context_window=128_000,
        supports_tools=True,
    )


def test_model_router_supports_preferred_route_and_runtime_switch() -> None:
    primary = model(
        "planner-primary",
        roles=frozenset({ModelRole.PLANNER}),
        capabilities=frozenset({"graph_reasoning"}),
    )
    fallback = model(
        "planner-fallback",
        roles=frozenset({ModelRole.PLANNER}),
        capabilities=frozenset({"graph_reasoning"}),
    )
    router = ModelRouter(
        (primary, fallback),
        RoutingPolicy(
            preferred_by_role={ModelRole.PLANNER: primary.model_id},
            fallbacks_by_role={ModelRole.PLANNER: (fallback.model_id,)},
        ),
    )
    request = RouteRequest(
        role=ModelRole.PLANNER,
        required_capabilities=frozenset({"graph_reasoning"}),
        minimum_context=32_000,
        requires_tools=True,
    )

    selected = router.select(request)
    switched = router.switch(request, exclude_model_id=selected.model_id)

    assert selected.model_id == primary.model_id
    assert switched.model_id == fallback.model_id


def evidence_bundle() -> EvidenceBundle:
    return EvidenceBundle(
        candidate_id="candidate-1",
        target_ref="asset://route-1",
        identity_ref="identity://test-user",
        exact_input_refs=("artifact://input-1",),
        before_state_ref="artifact://before",
        after_state_ref="artifact://after",
        impact_statement="an authorization boundary was crossed",
        root_cause="object ownership was not verified",
        remediation="verify tenant and owner on every object operation",
        replay_trace_ref="artifact://replay-trace",
    )


def test_proof_gate_rejects_unreproduced_candidate() -> None:
    verdict = ValidationVerdict(
        candidate_id="candidate-1",
        kind=VerdictKind.REJECTED,
        validator_run_id="validator-1",
        reproduced_evidence_refs=(),
        reason="independent replay did not reproduce impact",
    )

    with pytest.raises(ValueError, match="NO EXPLOIT = NO REPORT"):
        ProofGate().compile_finding(
            finding_id="finding-1", evidence=evidence_bundle(), verdict=verdict
        )


def test_proof_gate_compiles_only_reproduced_evidence() -> None:
    verdict = ValidationVerdict(
        candidate_id="candidate-1",
        kind=VerdictKind.REPRODUCED,
        validator_run_id="validator-1",
        reproduced_evidence_refs=("artifact://validator-proof",),
        reason="impact reproduced from recorded preconditions",
    )

    finding = ProofGate().compile_finding(
        finding_id="finding-1", evidence=evidence_bundle(), verdict=verdict
    )

    assert finding.finding_id == "finding-1"
    assert finding.evidence_refs == (
        "artifact://input-1",
        "artifact://validator-proof",
    )
