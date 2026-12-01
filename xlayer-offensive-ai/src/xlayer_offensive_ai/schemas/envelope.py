from __future__ import annotations

CURRENT_SCHEMA_VERSION = 1
SUPPORTED_SCHEMA_VERSIONS = frozenset({CURRENT_SCHEMA_VERSION})


class UnsupportedSchemaVersionError(ValueError):
    """Raised before unrecognized data can enter the runtime."""


def require_supported_schema(version: int) -> None:
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise UnsupportedSchemaVersionError(
            f"unsupported schema version {version}; supported={sorted(SUPPORTED_SCHEMA_VERSIONS)}"
        )
