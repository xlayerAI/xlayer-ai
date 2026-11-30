from __future__ import annotations

from .models import MicroVMLease, MicroVMState


class MicroVMLifecycle:
    """Validates the disposable execution lease lifecycle."""

    _ALLOWED: dict[MicroVMState, frozenset[MicroVMState]] = {
        MicroVMState.REQUESTED: frozenset({MicroVMState.PROVISIONING}),
        MicroVMState.PROVISIONING: frozenset({MicroVMState.READY, MicroVMState.DESTROYED}),
        MicroVMState.READY: frozenset({MicroVMState.BUSY, MicroVMState.DESTROYED}),
        MicroVMState.BUSY: frozenset({MicroVMState.SEALED, MicroVMState.DESTROYED}),
        MicroVMState.SEALED: frozenset({MicroVMState.DESTROYED}),
        MicroVMState.DESTROYED: frozenset(),
    }

    def transition(
        self,
        lease: MicroVMLease,
        state: MicroVMState,
        *,
        artifact_manifest_ref: str | None = None,
    ) -> MicroVMLease:
        if state not in self._ALLOWED[lease.state]:
            raise ValueError(f"invalid micro-VM transition: {lease.state} -> {state}")
        if state is MicroVMState.SEALED and not artifact_manifest_ref:
            raise ValueError("sealing a micro-VM requires an artifact manifest")
        return lease.with_state(state, artifact_manifest_ref=artifact_manifest_ref)
