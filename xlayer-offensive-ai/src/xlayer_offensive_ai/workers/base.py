from __future__ import annotations

from typing import Protocol

from ..domain import Observation, Target


class Worker(Protocol):
    name: str

    async def execute(self, target: Target) -> Observation: ...
