from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from websockets.asyncio.client import ClientConnection, connect


class CDPProtocolError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class CDPEvent:
    method: str
    params: Mapping[str, Any]
    session_id: str | None = None


class CDPWebSocketClient:
    """Multiplexed Chrome DevTools Protocol client over one browser WebSocket."""

    def __init__(self, websocket_url: str, *, max_message_bytes: int = 32 * 1024 * 1024) -> None:
        self.websocket_url = websocket_url
        self.max_message_bytes = max_message_bytes
        self._connection: ClientConnection | None = None
        self._reader: asyncio.Task[None] | None = None
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._events: asyncio.Queue[CDPEvent] = asyncio.Queue()
        self._next_id = 0

    async def open(self) -> None:
        if self._connection is not None:
            return
        self._connection = await connect(
            self.websocket_url,
            compression=None,
            max_size=self.max_message_bytes,
            proxy=None,
        )
        self._reader = asyncio.create_task(self._read_loop())

    async def command(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        if self._connection is None:
            raise RuntimeError("CDP client is not open")
        self._next_id += 1
        command_id = self._next_id
        loop = asyncio.get_running_loop()
        future: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[command_id] = future
        message: dict[str, Any] = {
            "id": command_id,
            "method": method,
            "params": dict(params or {}),
        }
        if session_id is not None:
            message["sessionId"] = session_id
        try:
            await self._connection.send(
                json.dumps(message, sort_keys=True, separators=(",", ":"))
            )
            response = await future
        finally:
            self._pending.pop(command_id, None)
        if "error" in response:
            error = response["error"]
            raise CDPProtocolError(
                f"{method} failed: {error.get('message', 'unknown CDP error')}"
            )
        return dict(response.get("result", {}))

    async def next_event(self, *, wait_seconds: float | None = None) -> CDPEvent:
        if wait_seconds is None:
            return await self._events.get()
        async with asyncio.timeout(wait_seconds):
            return await self._events.get()

    def drain_events(self) -> tuple[CDPEvent, ...]:
        events = []
        while True:
            try:
                events.append(self._events.get_nowait())
            except asyncio.QueueEmpty:
                return tuple(events)

    async def _read_loop(self) -> None:
        if self._connection is None:
            return
        try:
            async for raw_message in self._connection:
                data = json.loads(raw_message)
                if "id" in data:
                    future = self._pending.get(int(data["id"]))
                    if future is not None and not future.done():
                        future.set_result(data)
                    continue
                method = data.get("method")
                if method:
                    await self._events.put(
                        CDPEvent(
                            method=str(method),
                            params=dict(data.get("params", {})),
                            session_id=(str(data["sessionId"]) if data.get("sessionId") else None),
                        )
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            for future in self._pending.values():
                if not future.done():
                    future.set_exception(CDPProtocolError(f"CDP connection closed: {exc}"))

    async def close(self) -> None:
        if self._connection is not None:
            await self._connection.close()
        if self._reader is not None:
            self._reader.cancel()
            await asyncio.gather(self._reader, return_exceptions=True)
        self._reader = None
        self._connection = None

    async def __aenter__(self) -> CDPWebSocketClient:
        await self.open()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
