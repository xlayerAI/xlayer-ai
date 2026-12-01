from __future__ import annotations

import base64
import json
import shutil
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
from websockets.asyncio.server import serve

from xlayer_offensive_ai.browser import (
    BrowserContextSpec,
    BrowserScopeViolation,
    CDPEvent,
    CDPWebSocketClient,
    ChromiumLauncher,
    DirectCDPBrowserRuntime,
)
from xlayer_offensive_ai.storage import ContentAddressedArtifactStore


async def test_cdp_transport_multiplexes_commands_and_events() -> None:
    async def handler(connection) -> None:
        async for raw_message in connection:
            command = json.loads(raw_message)
            await connection.send(
                json.dumps(
                    {
                        "method": "Page.loadEventFired",
                        "params": {"timestamp": 1.0},
                        "sessionId": command.get("sessionId"),
                    }
                )
            )
            await connection.send(
                json.dumps({"id": command["id"], "result": {"ok": True}})
            )

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        async with CDPWebSocketClient(f"ws://127.0.0.1:{port}") as client:
            result = await client.command("Page.enable", session_id="session-1")
            event = await client.next_event(wait_seconds=1)

    assert result == {"ok": True}
    assert event.method == "Page.loadEventFired"
    assert event.session_id == "session-1"


class FakeCDPClient:
    def __init__(self) -> None:
        self.current_url = "about:blank"
        self.events: deque[CDPEvent] = deque()
        self.closed = False

    async def open(self) -> None:
        return

    async def close(self) -> None:
        self.closed = True

    def drain_events(self) -> tuple[CDPEvent, ...]:
        drained = tuple(self.events)
        self.events.clear()
        return drained

    async def next_event(self, *, wait_seconds: float | None = None) -> CDPEvent:
        return self.events.popleft()

    async def command(self, method, params=None, *, session_id=None):
        params = params or {}
        if method == "Target.createBrowserContext":
            return {"browserContextId": "browser-context-1"}
        if method == "Target.createTarget":
            return {"targetId": "target-1"}
        if method == "Target.attachToTarget":
            return {"sessionId": "session-1"}
        if method == "Page.navigate":
            self.current_url = params["url"]
            self.events.extend(
                (
                    CDPEvent(
                        "Network.requestWillBeSent",
                        {"request": {"url": self.current_url, "method": "GET"}},
                        "session-1",
                    ),
                    CDPEvent(
                        "Page.frameNavigated",
                        {"frame": {"url": self.current_url}},
                        "session-1",
                    ),
                    CDPEvent("Page.loadEventFired", {"timestamp": 1.0}, "session-1"),
                )
            )
            return {"frameId": "frame-1"}
        if method == "Runtime.evaluate":
            value = {
                "url": self.current_url,
                "title": "" if self.current_url == "about:blank" else "XLayer Fake Lab",
                "localStorage": (
                    {} if self.current_url == "about:blank" else {"tenant": "alpha"}
                ),
                "sessionStorage": {},
            }
            return {"result": {"value": value}}
        if method == "Network.getCookies":
            return {"cookies": [{"name": "session", "value": "redacted-in-real-store"}]}
        if method == "DOMSnapshot.captureSnapshot":
            return {"documents": [], "strings": []}
        if method == "Page.captureScreenshot":
            return {"data": base64.b64encode(b"png-bytes").decode()}
        return {}


async def test_direct_cdp_runtime_builds_state_delta_and_artifacts_with_fake_transport(
    tmp_path,
) -> None:
    origin = "http://127.0.0.1:8000"
    artifacts = ContentAddressedArtifactStore(tmp_path / "artifacts")
    client = FakeCDPClient()
    runtime = DirectCDPBrowserRuntime(
        BrowserContextSpec(
            context_id="context-1",
            task_id="task-1",
            allowed_origins=(origin,),
            identity_ref="identity://local",
        ),
        client,  # type: ignore[arg-type]
        artifacts,
    )

    async with runtime:
        observation, captured = await runtime.observe(f"{origin}/account")

        assert observation.title == "XLayer Fake Lab"
        assert observation.state_delta is not None
        assert observation.state_delta.changes["localStorage"]["after"] == {
            "tenant": "alpha"
        }
        assert observation.screenshot_ref is not None
        assert artifacts.verify(observation.screenshot_ref)
        assert captured.dom_snapshot_ref is not None
        assert artifacts.verify(captured.dom_snapshot_ref)

        with pytest.raises(BrowserScopeViolation):
            await runtime.observe("https://outside.example/")

    assert client.closed


class PageHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"""
        <!doctype html>
        <html><head><title>XLayer CDP Lab</title></head>
        <body><main id="app">authorized local lab</main>
        <script>localStorage.setItem('tenant', 'alpha');</script></body></html>
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        return


def usable_chromium() -> bool:
    executable = shutil.which("google-chrome")
    if executable is not None:
        return True
    return shutil.which("chromium") is not None and Path("/usr/lib/chromium/chromium").exists()


@pytest.mark.skipif(
    not usable_chromium(),
    reason="local Chromium executable is unavailable",
)
async def test_direct_cdp_runtime_captures_authorized_browser_state(tmp_path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), PageHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    artifacts = ContentAddressedArtifactStore(tmp_path / "artifacts")

    try:
        launched = await ChromiumLauncher(allow_no_sandbox=True).launch(timeout_seconds=20)
        async with launched:
            runtime = DirectCDPBrowserRuntime(
                BrowserContextSpec(
                    context_id="context-1",
                    task_id="task-1",
                    allowed_origins=(origin,),
                    identity_ref="identity://local",
                ),
                CDPWebSocketClient(launched.websocket_url),
                artifacts,
            )
            async with runtime:
                observation, captured = await runtime.observe(f"{origin}/account")

                assert observation.title == "XLayer CDP Lab"
                assert observation.url == f"{origin}/account"
                assert observation.state_delta is not None
                assert observation.state_delta.changes["localStorage"]["after"] == {
                    "tenant": "alpha"
                }
                assert observation.screenshot_ref is not None
                assert artifacts.verify(observation.screenshot_ref)
                assert artifacts.verify(observation.replay_trace_ref or "")
                assert captured.dom_snapshot_ref is not None
                assert artifacts.verify(captured.dom_snapshot_ref)
                assert captured.network_ref is not None
                assert artifacts.verify(captured.network_ref)

                with pytest.raises(BrowserScopeViolation):
                    await runtime.observe("http://example.com/")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
