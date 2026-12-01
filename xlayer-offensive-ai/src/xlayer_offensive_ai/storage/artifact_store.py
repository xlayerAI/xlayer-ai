from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class ArtifactMetadata:
    uri: str
    sha256: str
    size_bytes: int
    media_type: str
    path: Path


class ContentAddressedArtifactStore:
    """Immutable local artifact store addressed by SHA-256 digest."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def put_bytes(self, content: bytes, *, media_type: str) -> ArtifactMetadata:
        if not media_type.strip():
            raise ValueError("media_type cannot be empty")
        digest = hashlib.sha256(content).hexdigest()
        destination = self._path(digest)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            if destination.read_bytes() != content:
                raise ValueError("artifact digest collision or store corruption")
        else:
            descriptor, temporary = tempfile.mkstemp(dir=self.root, prefix="artifact-")
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, destination)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
        return ArtifactMetadata(
            uri=f"artifact://sha256/{digest}",
            sha256=digest,
            size_bytes=len(content),
            media_type=media_type,
            path=destination,
        )

    def put_json(self, value: Mapping[str, Any]) -> ArtifactMetadata:
        content = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
        return self.put_bytes(content, media_type="application/json")

    def read(self, digest_or_uri: str) -> bytes:
        digest = self._digest(digest_or_uri)
        content = self._path(digest).read_bytes()
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError("artifact hash verification failed")
        return content

    def verify(self, digest_or_uri: str) -> bool:
        try:
            self.read(digest_or_uri)
        except (FileNotFoundError, ValueError):
            return False
        return True

    def _path(self, digest: str) -> Path:
        return self.root / digest[:2] / digest[2:]

    @staticmethod
    def _digest(digest_or_uri: str) -> str:
        prefix = "artifact://sha256/"
        digest = digest_or_uri.removeprefix(prefix)
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise ValueError("invalid SHA-256 artifact reference")
        return digest
