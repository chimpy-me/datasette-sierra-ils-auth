"""The add-on's one SQLite table: a log of sign-in events.

The log decides nothing. Who may do what comes from the staff-groups file.

Opening an old (v1 or v2) database drops the tables that held users, roles and
password hashes, then makes sure the old bytes are gone from the database file
and from its write-ahead log or rollback journal, and only then writes version 3.
A version below 3 means "not finished", so the next start tries again.

What this cannot reach: disk blocks of a journal file that was already deleted
before the upgrade (the file system may still hold them), any backup or
copy of the database taken earlier, and the temporary files and journal that
VACUUM itself uses, which SQLite unlinks and does not wipe.
"""

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 3
BUSY_TIMEOUT = 5  # seconds to wait for another connection during the upgrade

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


class ScrubIncomplete(RuntimeError):
    """The old tables are dropped but their bytes may still be on disk; version 3 was not written."""


class NotASignInLog(RuntimeError):
    """The file has tables named like the retired ones but no v1 or v2 version row; nothing was changed."""


def _retired_present(conn: sqlite3.Connection) -> list[str]:
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    return sorted(names & set(RETIRED_TABLES))


def _upgrade(path: Path) -> None:
    """Bring a new, v1 or v2 database to v3. A v3 database is left untouched. Safe to run again.

    The retired tables are dropped only from a file whose version row says 1 or 2.
    A file with any of those table names and no such row may belong to something
    else: NotASignInLog, and the file is not changed.
    """
    conn = sqlite3.connect(path, timeout=BUSY_TIMEOUT, isolation_level=None)
    try:
        version = _version(conn)
        if version >= SCHEMA_VERSION:
            return
        if version not in (1, 2):
            found = _retired_present(conn)
            if found:
                raise NotASignInLog(
                    f"{path} has tables named {', '.join(found)} but no sign-in log version row, "
                    "so it may be another program's database; it was not changed"
                )
        # Step A: in one transaction, create what is missing and drop the retired tables.
        # secure_delete overwrites the freed pages with zeros.
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in _CREATE_SQL.split(";"):
                if statement.strip():
                    conn.execute(statement)
            for table in RETIRED_TABLES:
                conn.execute(f"DROP TABLE IF EXISTS {table}")
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        # Freed pages (from rows or tables deleted long ago, without secure_delete) still hold old bytes:
        # VACUUM rewrites the file, and with secure_delete on it zeroes what it frees.
        try:
            conn.execute("VACUUM")
        except sqlite3.Error as e:
            raise ScrubIncomplete(f"the database could not be vacuumed ({e})") from e
        # Step B: make the leftovers go.
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0].lower()
        if mode == "wal":
            # Old frames stay in the -wal file until it is folded in and emptied.
            busy = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
            if busy:
                raise ScrubIncomplete("another connection holds the database, so the write-ahead log could not be emptied")
        # In a rollback mode there is nothing to do: journal_mode is not stored in the file, so this
        # connection is in delete mode, and its first commit in step A removed any journal file that
        # another connection left behind (persist or truncate mode), body bytes included.
        # Step C: only now is the scrub known complete.
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM _schema_version")
            conn.execute("INSERT INTO _schema_version (version) VALUES (?)", (SCHEMA_VERSION,))
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


class SignInLog:
    """Append-only log of sign-in events."""

    def __init__(self, path: Path):
        self.path = Path(path)
        _upgrade(self.path)

    def record(self, login: str, event: str, details: str | None = None) -> None:
        try:
            self._insert(login, event, details)
        except sqlite3.OperationalError:
            # The file was deleted under us (connect recreated it empty): build the log again, once.
            _upgrade(self.path)
            self._insert(login, event, details)

    def _insert(self, login, event, details):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "INSERT INTO auth_log (sierra_login, event, details) VALUES (?, ?, ?)",
                (login, event, details),
            )
            conn.commit()
        finally:
            conn.close()
