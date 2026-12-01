from __future__ import annotations

from collections.abc import Callable

from .models import ModelDescriptor, RouteRequest, RouteSelection, RoutingPolicy


class ModelRouter:
    """Selects a compatible model for single, dual, or role-policy deployments."""

    def __init__(
        self,
        models: tuple[ModelDescriptor, ...],
        policy: RoutingPolicy,
        *,
        availability: Callable[[str], bool] | None = None,
    ) -> None:
        self._models = {model.model_id: model for model in models}
        self.policy = policy
        self.availability = availability or (lambda _: True)

    def select(self, request: RouteRequest) -> RouteSelection:
        ordered_ids = self._ordered_candidates(request)
        for rank, model_id in enumerate(ordered_ids):
            model = self._models.get(model_id)
            if model and self._compatible(model, request):
                source = "preferred" if rank == 0 else "fallback"
                return RouteSelection(
                    model_id=model.model_id,
                    role=request.role,
                    reason=f"selected compatible {source} route",
                    fallback_rank=rank,
                )
        raise LookupError(f"no compatible model route for role {request.role}")

    def switch(self, request: RouteRequest, *, exclude_model_id: str) -> RouteSelection:
        ordered_ids = tuple(
            model_id
            for model_id in self._ordered_candidates(request)
            if model_id != exclude_model_id
        )
        for rank, model_id in enumerate(ordered_ids, start=1):
            model = self._models.get(model_id)
            if model and self._compatible(model, request):
                return RouteSelection(
                    model_id=model.model_id,
                    role=request.role,
                    reason=f"runtime switch from {exclude_model_id}",
                    fallback_rank=rank,
                )
        raise LookupError(f"no compatible switch target for role {request.role}")

    def _ordered_candidates(self, request: RouteRequest) -> tuple[str, ...]:
        preferred = self.policy.preferred_by_role.get(request.role)
        configured = self.policy.fallbacks_by_role.get(request.role, ())
        remaining = tuple(sorted(self._models))
        ordered = ((preferred,) if preferred else ()) + configured + remaining
        return tuple(dict.fromkeys(ordered))

    def _compatible(self, model: ModelDescriptor, request: RouteRequest) -> bool:
        return (
            model.enabled
            and self.availability(model.model_id)
            and request.role in model.roles
            and request.required_capabilities <= model.capabilities
            and model.context_window >= request.minimum_context
            and (not request.requires_tools or model.supports_tools)
        )
