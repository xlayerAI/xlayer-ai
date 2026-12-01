from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from ..schemas.envelope import CURRENT_SCHEMA_VERSION, require_supported_schema


class DatasetSplit(StrEnum):
    TRAIN = "train"
    VALIDATION = "validation"
    TEST = "test"


@dataclass(frozen=True, slots=True)
class DatasetEntry:
    entry_id: str
    uri: str
    sha256: str
    source: str
    license_id: str
    split: DatasetSplit
    record_count: int
    contains_secrets: bool = False

    def __post_init__(self) -> None:
        if not all(
            value.strip() for value in (self.entry_id, self.uri, self.source, self.license_id)
        ):
            raise ValueError("dataset identity, URI, source, and license are required")
        if len(self.sha256) != 64 or any(
            character not in "0123456789abcdef" for character in self.sha256
        ):
            raise ValueError("dataset sha256 must be a lowercase hexadecimal digest")
        if self.record_count < 1:
            raise ValueError("dataset record_count must be positive")

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "uri": self.uri,
            "sha256": self.sha256,
            "source": self.source,
            "license_id": self.license_id,
            "split": self.split.value,
            "record_count": self.record_count,
            "contains_secrets": self.contains_secrets,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DatasetEntry:
        return cls(
            entry_id=str(data["entry_id"]),
            uri=str(data["uri"]),
            sha256=str(data["sha256"]),
            source=str(data["source"]),
            license_id=str(data["license_id"]),
            split=DatasetSplit(str(data["split"])),
            record_count=int(data["record_count"]),
            contains_secrets=bool(data.get("contains_secrets", False)),
        )

    def verify_file(self, path: str | Path) -> bool:
        digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        return digest == self.sha256


@dataclass(frozen=True, slots=True)
class DatasetManifest:
    name: str
    entries: tuple[DatasetEntry, ...]
    schema_version: int = CURRENT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_supported_schema(self.schema_version)
        if not self.name.strip() or not self.entries:
            raise ValueError("dataset manifest name and entries are required")
        entry_ids = [entry.entry_id for entry in self.entries]
        if len(set(entry_ids)) != len(entry_ids):
            raise ValueError("dataset entry IDs must be unique")
        test_digests = {
            entry.sha256 for entry in self.entries if entry.split is DatasetSplit.TEST
        }
        training_digests = {
            entry.sha256 for entry in self.entries if entry.split is DatasetSplit.TRAIN
        }
        if test_digests & training_digests:
            raise ValueError("the same content cannot appear in train and test splits")
        if any(entry.contains_secrets for entry in self.entries):
            raise ValueError("dataset entries flagged with secrets cannot enter a manifest")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "entries": [entry.to_dict() for entry in self.entries],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DatasetManifest:
        return cls(
            schema_version=int(data["schema_version"]),
            name=str(data["name"]),
            entries=tuple(DatasetEntry.from_dict(item) for item in data["entries"]),
        )
