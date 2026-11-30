from __future__ import annotations

import asyncio
from http.client import HTTPResponse
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ..domain import Observation, Target


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class HttpMetadataWorker:
    """Collects response metadata with one non-destructive HEAD request."""

    name = "http-metadata"

    def __init__(self, timeout_seconds: float = 5.0) -> None:
        self.timeout_seconds = timeout_seconds

    async def execute(self, target: Target) -> Observation:
        return await asyncio.to_thread(self._request, target)

    def _request(self, target: Target) -> Observation:
        request = Request(
            target.url,
            method="HEAD",
            headers={"User-Agent": "XLayer-Authorized-Research/0.1"},
        )
        opener = build_opener(_NoRedirect)

        try:
            with opener.open(request, timeout=self.timeout_seconds) as response:
                return self._observation(target, response, response.status)
        except HTTPError as exc:
            return self._observation(target, exc, exc.code)
        except URLError as exc:
            raise RuntimeError(f"HTTP metadata request failed: {exc.reason}") from exc

    def _observation(
        self,
        target: Target,
        response: HTTPResponse | HTTPError,
        status: int,
    ) -> Observation:
        allowed_headers = {
            "content-type",
            "content-length",
            "server",
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "location",
        }
        headers = {
            key.lower(): value
            for key, value in response.headers.items()
            if key.lower() in allowed_headers
        }
        return Observation(
            worker=self.name,
            target=target.url,
            summary=f"HEAD request returned HTTP {status}",
            evidence={"status": status, "headers": headers},
            request_count=1,
        )
