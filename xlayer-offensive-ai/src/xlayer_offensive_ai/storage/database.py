from __future__ import annotations

import sqlite3

DATABASE_SCHEMA_VERSION = 1


class UnsupportedDatabaseSchemaError(RuntimeError):
    pass


def require_database_schema(connection: sqlite3.Connection) -> None:
    current = int(connection.execute("PRAGMA user_version").fetchone()[0])
    if current == 0:
        connection.execute(f"PRAGMA user_version = {DATABASE_SCHEMA_VERSION}")
        return
    if current != DATABASE_SCHEMA_VERSION:
        raise UnsupportedDatabaseSchemaError(
            f"database schema version {current} is unsupported; "
            f"expected {DATABASE_SCHEMA_VERSION}"
        )
