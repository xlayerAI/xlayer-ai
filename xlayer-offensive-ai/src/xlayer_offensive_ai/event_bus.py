from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from .domain import Event


class EventBus:
    """Small in-process event bus; production deployments can replace it with JetStream."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[Event]] = set()
        self._history: list[Event] = []

    @property
    def history(self) -> tuple[Event, ...]:
        return tuple(self._history)

    async def publish(self, event: Event) -> None:
        self._history.append(event)
        for queue in tuple(self._subscribers):
            await queue.put(event)

    async def subscribe(self) -> AsyncIterator[Event]:
        queue: asyncio.Queue[Event] = asyncio.Queue()
        self._subscribers.add(queue)
        try:
            while True:
                yield await queue.get()
        finally:
            self._subscribers.discard(queue)
