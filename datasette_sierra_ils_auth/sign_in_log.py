"""The add-on's one SQLite table: a log of sign-in events.

The log decides nothing. Who may do what comes from the staff-groups file.
"""

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 3

# Tables the v1 and v2 databases kept besides the log (users, roles, password hashes).
RETIRED_TABLES = ("role_permissions", "user_roles", "permissions", "roles", "users")

_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS _schema_version (
    version INTEGER PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS auth_log (
    id INTEGER PRIMARY KEY,
    timestamp TEXT DEFAULT (datetime('now')),
    sierra_login TEXT NOT NULL,
    event TEXT NOT NULL,
    details TEXT
);
"""


def _version(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute("SELECT version FROM _schema_version LIMIT 1").fetchone()
    except sqlite3.OperationalError:
        return 0
    return row[0] if row else 0


def _upgrade(path: Path) -> None:
    """Bring a new, v1 or v2 database to v3, once. A v3 database is left untouched."""
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        if _version(conn) >= SCHEMA_VERSION:
            return
        # Overwrite freed pages with zeros, so dropped password hashes leave no bytes behind.
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in _CREATE_SQL.split(";"):
                if statement.strip():
                    conn.execute(statement)
            for table in RETIRED_TABLES:
                conn.execute(f"DROP TABLE IF EXISTS {table}")
            conn.execute("DELETE FROM _schema_version")
            conn.execute("INSERT INTO _schema_version (version) VALUES (?)", (SCHEMA_VERSION,))
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        if conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal":
            # Frames in the write-ahead log still hold the old pages until it is folded in and emptied.
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()


class SignInLog:
    """Append-only log of sign-in events."""

    def __init__(self, path: Path):
        self.path = Path(path)
        _upgrade(self.path)

    def record(self, login: str, event: str, details: str | None = None) -> None:
        if not self.path.exists():  # someone deleted the file; the log starts again
            _upgrade(self.path)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "INSERT INTO auth_log (sierra_login, event, details) VALUES (?, ?, ?)",
                (login, event, details),
            )
            conn.commit()
        finally:
            conn.close()
