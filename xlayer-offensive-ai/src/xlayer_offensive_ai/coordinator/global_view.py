from __future__ import annotations

from .models import GlobalViewSnapshot, MissionStatus


class CoordinatorGlobalView:
    """Authoritative in-memory view used by the current Coordinator implementation."""

    def __init__(self, mission_id: str, engagement_id: str) -> None:
        self.mission_id = mission_id
        self.engagement_id = engagement_id
        self.status = MissionStatus.CREATED
        self.asset_graph_revision = 0
        self.exploration_graph_revision = 0
        self._active_solver_ids: set[str] = set()
        self._microvm_leases: set[str] = set()
        self._browser_contexts: set[str] = set()
        self._model_assignments: dict[str, str] = {}
        self._remaining_budgets: dict[str, int] = {}
        self._unresolved_hypotheses: set[str] = set()
        self._validation_queue: set[str] = set()

    def set_status(self, status: MissionStatus) -> None:
        self.status = status

    def record_graph_revisions(self, *, asset: int, exploration: int) -> None:
        if asset < self.asset_graph_revision or exploration < self.exploration_graph_revision:
            raise ValueError("graph revisions cannot move backwards")
        self.asset_graph_revision = asset
        self.exploration_graph_revision = exploration

    def add_solver(self, solver_id: str) -> None:
        self._active_solver_ids.add(solver_id)

    def remove_solver(self, solver_id: str) -> None:
        self._active_solver_ids.discard(solver_id)

    def attach_microvm(self, lease_id: str) -> None:
        self._microvm_leases.add(lease_id)

    def detach_microvm(self, lease_id: str) -> None:
        self._microvm_leases.discard(lease_id)

    def attach_browser_context(self, context_id: str) -> None:
        self._browser_contexts.add(context_id)

    def detach_browser_context(self, context_id: str) -> None:
        self._browser_contexts.discard(context_id)

    def assign_model(self, role: str, model_id: str) -> None:
        self._model_assignments[role] = model_id

    def set_budget(self, name: str, remaining: int) -> None:
        if remaining < 0:
            raise ValueError("remaining budget cannot be negative")
        self._remaining_budgets[name] = remaining

    def track_hypothesis(self, hypothesis_id: str) -> None:
        self._unresolved_hypotheses.add(hypothesis_id)

    def resolve_hypothesis(self, hypothesis_id: str) -> None:
        self._unresolved_hypotheses.discard(hypothesis_id)

    def request_validation(self, candidate_id: str) -> None:
        self._validation_queue.add(candidate_id)

    def finish_validation(self, candidate_id: str) -> None:
        self._validation_queue.discard(candidate_id)

    def snapshot(self) -> GlobalViewSnapshot:
        return GlobalViewSnapshot(
            mission_id=self.mission_id,
            engagement_id=self.engagement_id,
            status=self.status,
            asset_graph_revision=self.asset_graph_revision,
            exploration_graph_revision=self.exploration_graph_revision,
            active_solver_ids=tuple(sorted(self._active_solver_ids)),
            microvm_leases=tuple(sorted(self._microvm_leases)),
            browser_contexts=tuple(sorted(self._browser_contexts)),
            model_assignments=dict(sorted(self._model_assignments.items())),
            remaining_budgets=dict(sorted(self._remaining_budgets.items())),
            unresolved_hypotheses=tuple(sorted(self._unresolved_hypotheses)),
            validation_queue=tuple(sorted(self._validation_queue)),
        )
