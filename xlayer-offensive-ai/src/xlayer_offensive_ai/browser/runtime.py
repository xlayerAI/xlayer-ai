from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ..storage import ContentAddressedArtifactStore
from .models import BrowserContextSpec, BrowserObservation, BrowserStateDelta
from .transport import CDPEvent, CDPWebSocketClient


class BrowserScopeViolation(PermissionError):
    pass


@dataclass(frozen=True, slots=True)
class BrowserRuntimeArtifacts:
    dom_snapshot_ref: str | None
    storage_state_ref: str
    network_ref: str | None


class DirectCDPBrowserRuntime:
    """Isolated direct-CDP observation runtime with origin reauthorization."""

    _state_expression = """
    (() => {
      const readStorage = (storage) => {
        try {
          const value = {};
          for (let index = 0; index < storage.length; index += 1) {
            const key = storage.key(index);
            value[key] = storage.getItem(key);
          }
          return value;
        } catch (_) { return {}; }
      };
      return {
        url: location.href,
        title: document.title,
        localStorage: readStorage(localStorage),
        sessionStorage: readStorage(sessionStorage)
      };
    })()
    """

    def __init__(
        self,
        spec: BrowserContextSpec,
        client: CDPWebSocketClient,
        artifacts: ContentAddressedArtifactStore,
    ) -> None:
        self.spec = spec
        self.client = client
        self.artifacts = artifacts
        self.browser_context_id: str | None = None
        self.target_id: str | None = None
        self.session_id: str | None = None
        self._trace: list[dict[str, Any]] = []

    async def start(self) -> None:
        await self.client.open()
        context = await self._command("Target.createBrowserContext")
        self.browser_context_id = str(context["browserContextId"])
        target = await self._command(
            "Target.createTarget",
            {"url": "about:blank", "browserContextId": self.browser_context_id},
        )
        self.target_id = str(target["targetId"])
        attached = await self._command(
            "Target.attachToTarget",
            {"targetId": self.target_id, "flatten": True},
        )
        self.session_id = str(attached["sessionId"])
        for method in ("Page.enable", "Runtime.enable"):
            await self._session_command(method)
        if self.spec.capture.capture_network:
            await self._session_command("Network.enable")
        if self.spec.capture.capture_console:
            await self._session_command("Log.enable")
        self.client.drain_events()

    async def observe(
        self,
        url: str,
        *,
        load_timeout_seconds: float = 15,
    ) -> tuple[BrowserObservation, BrowserRuntimeArtifacts]:
        self._require_started()
        self._authorize_url(url)
        before_state, before_ref = await self._capture_state()
        self.client.drain_events()
        navigation = await self._session_command("Page.navigate", {"url": url})
        if navigation.get("errorText"):
            raise RuntimeError(f"navigation failed: {navigation['errorText']}")
        network_events = await self._wait_for_load(load_timeout_seconds=load_timeout_seconds)
        after_state, after_ref = await self._capture_state()

        network_ref = None
        network_artifact_refs: tuple[str, ...] = ()
        if self.spec.capture.capture_network:
            network_artifact = self.artifacts.put_json({"events": network_events})
            network_ref = network_artifact.uri
            network_artifact_refs = (network_ref,)

        dom_ref = None
        if self.spec.capture.capture_dom_snapshots:
            dom = await self._session_command(
                "DOMSnapshot.captureSnapshot",
                {"computedStyles": [], "includePaintOrder": False},
            )
            dom_ref = self.artifacts.put_json(dom).uri

        screenshot_ref = None
        if self.spec.capture.capture_screenshots:
            screenshot = await self._session_command(
                "Page.captureScreenshot",
                {"format": "png", "fromSurface": True},
            )
            screenshot_ref = self.artifacts.put_bytes(
                base64.b64decode(str(screenshot["data"])),
                media_type="image/png",
            ).uri

        trace_ref = self.artifacts.put_json({"commands": self._trace}).uri
        changes = {
            key: {"before": before_state.get(key), "after": after_state.get(key)}
            for key in sorted(before_state.keys() | after_state.keys())
            if before_state.get(key) != after_state.get(key)
        }
        observation = BrowserObservation(
            context_id=self.spec.context_id,
            url=str(after_state.get("url", url)),
            title=str(after_state.get("title", "")),
            network_artifact_refs=network_artifact_refs,
            screenshot_ref=screenshot_ref,
            state_delta=BrowserStateDelta(before_ref, after_ref, changes),
            replay_trace_ref=trace_ref,
        )
        return observation, BrowserRuntimeArtifacts(dom_ref, after_ref, network_ref)

    async def _capture_state(self) -> tuple[dict[str, Any], str]:
        evaluated = await self._session_command(
            "Runtime.evaluate",
            {"expression": self._state_expression, "returnByValue": True},
        )
        state = dict(evaluated["result"].get("value", {}))
        current_url = str(state.get("url", "about:blank"))
        if current_url != "about:blank":
            self._authorize_url(current_url)
            cookies = await self._session_command("Network.getCookies", {"urls": [current_url]})
            state["cookies"] = cookies.get("cookies", [])
        artifact = self.artifacts.put_json(state)
        return state, artifact.uri

    async def _wait_for_load(self, *, load_timeout_seconds: float) -> list[dict[str, Any]]:
        network_events = []
        async with asyncio.timeout(load_timeout_seconds):
            while True:
                event = await self.client.next_event()
                if event.session_id not in {None, self.session_id}:
                    continue
                self._authorize_event(event)
                if event.method.startswith("Network."):
                    network_events.append(
                        {"method": event.method, "params": dict(event.params)}
                    )
                if event.method == "Page.loadEventFired":
                    return network_events

    def _authorize_event(self, event: CDPEvent) -> None:
        url = None
        if event.method == "Network.requestWillBeSent":
            request = event.params.get("request", {})
            if isinstance(request, dict):
                url = request.get("url")
        elif event.method == "Page.frameNavigated":
            frame = event.params.get("frame", {})
            if isinstance(frame, dict):
                url = frame.get("url")
        if isinstance(url, str) and not url.startswith(("about:", "data:", "blob:")):
            self._authorize_url(url)

    def _authorize_url(self, url: str) -> None:
        origin = self._origin(url)
        allowed = {self._origin(item) for item in self.spec.allowed_origins}
        if origin not in allowed:
            raise BrowserScopeViolation(f"browser origin is not authorized: {origin}")

    @staticmethod
    def _origin(url: str) -> str:
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise BrowserScopeViolation(f"browser URL has no authorized HTTP origin: {url}")
        default_port = 443 if parsed.scheme == "https" else 80
        port = parsed.port or default_port
        return f"{parsed.scheme.lower()}://{parsed.hostname.lower()}:{port}"

    async def _command(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        self._trace.append(
            {
                "method": method,
                "parameter_names": sorted((params or {}).keys()),
                "session": bool(session_id),
            }
        )
        return await self.client.command(method, params, session_id=session_id)

    async def _session_command(
        self,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._require_started()
        return await self._command(method, params, session_id=self.session_id)

    def _require_started(self) -> None:
        if self.session_id is None:
            raise RuntimeError("browser runtime has not started")

    async def close(self) -> None:
        if self.browser_context_id is not None:
            try:
                await self._command(
                    "Target.disposeBrowserContext",
                    {"browserContextId": self.browser_context_id},
                )
            finally:
                self.browser_context_id = None
                self.target_id = None
                self.session_id = None
        await self.client.close()

    async def __aenter__(self) -> DirectCDPBrowserRuntime:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
