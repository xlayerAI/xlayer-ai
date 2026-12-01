from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

LabResetHook = Callable[["LabDefinition"], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class LabDefinition:
    lab_id: str
    target_url: str
    scope_policy_ref: str
    reset_hook: str
    metadata: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not all(
            value.strip()
            for value in (self.lab_id, self.target_url, self.scope_policy_ref, self.reset_hook)
        ):
            raise ValueError("lab identifiers, target, scope, and reset hook are required")
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))


class LabRegistry:
    """Named authorized labs with explicit reset hooks."""

    def __init__(self) -> None:
        self._labs: dict[str, LabDefinition] = {}
        self._reset_hooks: dict[str, LabResetHook] = {}

    def register_reset_hook(self, name: str, hook: LabResetHook) -> None:
        if not name.strip() or name in self._reset_hooks:
            raise ValueError(f"reset hook name is empty or already registered: {name!r}")
        self._reset_hooks[name] = hook

    def register_lab(self, lab: LabDefinition) -> None:
        if lab.lab_id in self._labs:
            raise ValueError(f"lab already registered: {lab.lab_id}")
        if lab.reset_hook not in self._reset_hooks:
            raise ValueError(f"unknown lab reset hook: {lab.reset_hook}")
        self._labs[lab.lab_id] = lab

    def get(self, lab_id: str) -> LabDefinition:
        return self._labs[lab_id]

    def list(self) -> tuple[LabDefinition, ...]:
        return tuple(self._labs[key] for key in sorted(self._labs))

    async def reset(self, lab_id: str) -> None:
        lab = self.get(lab_id)
        await self._reset_hooks[lab.reset_hook](lab)
