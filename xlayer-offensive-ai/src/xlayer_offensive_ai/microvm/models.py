from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum


class MicroVMState(StrEnum):
    REQUESTED = "requested"
    PROVISIONING = "provisioning"
    READY = "ready"
    BUSY = "busy"
    SEALED = "sealed"
    DESTROYED = "destroyed"


@dataclass(frozen=True, slots=True)
class MicroVMLimits:
    vcpu: int
    memory_mib: int
    timeout_seconds: int
    disk_mib: int

    def __post_init__(self) -> None:
        if min(self.vcpu, self.memory_mib, self.timeout_seconds, self.disk_mib) < 1:
            raise ValueError("all micro-VM limits must be positive")


@dataclass(frozen=True, slots=True)
class MicroVMLease:
    lease_id: str
    task_id: str
    image_digest: str
    policy_token_ref: str
    limits: MicroVMLimits
    state: MicroVMState = MicroVMState.REQUESTED
    artifact_manifest_ref: str | None = None

    def with_state(
        self, state: MicroVMState, *, artifact_manifest_ref: str | None = None
    ) -> MicroVMLease:
        return replace(self, state=state, artifact_manifest_ref=artifact_manifest_ref)
