from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class LaunchedChromium:
    process: asyncio.subprocess.Process
    websocket_url: str
    profile: tempfile.TemporaryDirectory[str]

    async def close(self) -> None:
        if self.process.returncode is None:
            self.process.terminate()
            try:
                async with asyncio.timeout(5):
                    await self.process.wait()
            except TimeoutError:
                self.process.kill()
                await self.process.wait()
        self.profile.cleanup()

    async def __aenter__(self) -> LaunchedChromium:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class ChromiumLauncher:
    def __init__(
        self,
        executable: str | None = None,
        *,
        allow_no_sandbox: bool = False,
    ) -> None:
        self.executable = executable or shutil.which("chromium") or shutil.which("google-chrome")
        self.allow_no_sandbox = allow_no_sandbox

    async def launch(self, *, timeout_seconds: int = 10) -> LaunchedChromium:
        if self.executable is None:
            raise FileNotFoundError("Chromium or Google Chrome executable was not found")
        profile = tempfile.TemporaryDirectory(prefix="xlayer-chromium-")
        arguments = [
            self.executable,
            "--headless=new",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-default-apps",
            "--disable-extensions",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-default-browser-check",
            "--no-first-run",
            "--remote-debugging-port=0",
            f"--user-data-dir={profile.name}",
            "about:blank",
        ]
        if os.geteuid() == 0 or self.allow_no_sandbox:
            arguments.insert(1, "--no-sandbox")
        process = await asyncio.create_subprocess_exec(
            *arguments,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            websocket_url = await self._read_websocket_url(
                Path(profile.name) / "DevToolsActivePort",
                process,
                timeout_seconds,
            )
        except Exception:
            if process.returncode is None:
                process.kill()
                await process.wait()
            profile.cleanup()
            raise
        return LaunchedChromium(process, websocket_url, profile)

    @staticmethod
    async def _read_websocket_url(
        active_port_file: Path,
        process: asyncio.subprocess.Process,
        timeout_seconds: int,
    ) -> str:
        async with asyncio.timeout(timeout_seconds):
            while True:
                if process.returncode is not None:
                    raise RuntimeError(f"Chromium exited with status {process.returncode}")
                content = await asyncio.to_thread(
                    ChromiumLauncher._read_active_port_file,
                    active_port_file,
                )
                if content is not None:
                    lines = content.splitlines()
                    if len(lines) >= 2:
                        return f"ws://127.0.0.1:{int(lines[0])}{lines[1]}"
                await asyncio.sleep(0.05)

    @staticmethod
    def _read_active_port_file(active_port_file: Path) -> str | None:
        try:
            return active_port_file.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
