"""The database keeps only the sign-in log."""

import sqlite3

import pytest

from datasette_sierra_ils_auth import get_sign_in_log
from datasette_sierra_ils_auth import sign_in_log as sil
from datasette_sierra_ils_auth.sign_in_log import ScrubIncomplete, SignInLog

from .groups_fixture import make_doc
from .helpers import make_ds, own_cookie
from .test_groups_on_actor import gated_ds

# The v2 schema, copied here so the test does not borrow the code that retires it.
V2_SCHEMA = """
CREATE TABLE _schema_version (version INTEGER PRIMARY KEY);
CREATE TABLE users (
    id INTEGER PRIMARY KEY, sierra_login TEXT UNIQUE NOT NULL, display_name TEXT, email TEXT,
    is_active INTEGER DEFAULT 1, created_at TEXT DEFAULT (datetime('now')), last_login_at TEXT,
    password_hash TEXT
);
CREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT, is_default INTEGER DEFAULT 0);
CREATE TABLE user_roles (
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    role_id INTEGER REFERENCES roles(id) ON DELETE CASCADE,
    granted_at TEXT DEFAULT (datetime('now')), granted_by INTEGER REFERENCES users(id),
    PRIMARY KEY (user_id, role_id)
);
CREATE TABLE permissions (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT);
CREATE TABLE role_permissions (
    role_id INTEGER REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INTEGER REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);
CREATE TABLE auth_log (
    id INTEGER PRIMARY KEY, timestamp TEXT DEFAULT (datetime('now')),
    sierra_login TEXT NOT NULL, event TEXT NOT NULL, details TEXT
);
"""
HASH = "scrypt$16384$8$1$made-up-salt$made-up-hash-bytes"
RETIRED = {"users", "roles", "user_roles", "permissions", "role_permissions"}


def tables(path):
    conn = sqlite3.connect(path)
    try:
        return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()


def version(path):
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT version FROM _schema_version").fetchone()[0]
    finally:
        conn.close()


def plant_v2(path, wal=False, mode=None):
    """A v2 database with a log row, a user, a role grant and a password hash. Returns the open connection."""
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA secure_delete=OFF")  # builds differ in the default; planted bytes must stay where they fall
    if wal:
        mode = "WAL"
    if mode:
        conn.execute(f"PRAGMA journal_mode={mode}")
    conn.executescript(V2_SCHEMA)
    conn.execute("INSERT INTO _schema_version VALUES (2)")
    conn.execute("INSERT INTO auth_log (sierra_login, event) VALUES ('xmember', 'login_success')")
    conn.execute("INSERT INTO users (sierra_login, password_hash) VALUES ('xadmin', ?)", (HASH,))
    conn.execute("INSERT INTO roles (name) VALUES ('admin')")
    conn.execute("INSERT INTO user_roles (user_id, role_id) VALUES (1, 1)")
    conn.commit()
    return conn


def leftover_bytes(path):
    """The bytes of the database file and of its -wal and -journal files, whichever exist."""
    out = b""
    for suffix in ("", "-wal", "-journal"):
        p = path.parent / (path.name + suffix)
        if p.exists():
            out += p.read_bytes()
    return out


def test_fresh_database_has_only_the_log(tmp_path):
    path = tmp_path / "log.db"
    SignInLog(path)
    assert tables(path) == {"_schema_version", "auth_log"}
    assert version(path) == 3


def test_record_appends_to_the_log(tmp_path):
    path = tmp_path / "log.db"
    log = SignInLog(path)
    log.record("xmember", "login_success")
    log.record("xmember", "login_failure", "Missing credentials")
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT sierra_login, event, details FROM auth_log ORDER BY id").fetchall()
    conn.close()
    assert rows == [("xmember", "login_success", None), ("xmember", "login_failure", "Missing credentials")]


def test_a_v2_database_keeps_its_log_and_loses_the_rest(tmp_path):
    path = tmp_path / "log.db"
    plant_v2(path).close()
    # Control: the planted hash is really in the file, so its absence below means something.
    assert b"scrypt$" in leftover_bytes(path)
    SignInLog(path)
    assert tables(path) == {"_schema_version", "auth_log"} and not (tables(path) & RETIRED)
    assert version(path) == 3
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT sierra_login, event FROM auth_log").fetchall() == [("xmember", "login_success")]
    conn.close()
    assert b"scrypt$" not in leftover_bytes(path)


def test_a_v2_database_in_wal_mode_is_scrubbed_too(tmp_path):
    path = tmp_path / "log.db"
    other = plant_v2(path, wal=True)  # stays open: another connection holds the database
    try:
        assert b"scrypt$" in leftover_bytes(path)
        SignInLog(path)
        assert tables(path) == {"_schema_version", "auth_log"}
        assert version(path) == 3
        assert b"scrypt$" not in leftover_bytes(path)
    finally:
        other.close()
    assert b"scrypt$" not in leftover_bytes(path)


def test_opening_twice_changes_nothing(tmp_path):
    path = tmp_path / "log.db"
    plant_v2(path).close()
    SignInLog(path).record("xmember", "login_success")
    before = path.read_bytes()
    SignInLog(path)
    assert path.read_bytes() == before
    assert version(path) == 3


@pytest.mark.asyncio
async def test_the_user_and_role_pages_are_gone(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    for who in ("xadmin", None):
        cookies = own_cookie(ds, who) if who else None
        for page in ("/-/sierra-auth/admin/users", "/-/sierra-auth/admin/users/1"):
            r = await ds.client.get(page, cookies=cookies, follow_redirects=False)
            assert r.status_code == 404, (page, who)
        # Control: the add-on's other page is still there.
        assert (await ds.client.get("/-/sierra-auth/login", cookies=cookies)).status_code == 200


@pytest.mark.asyncio
async def test_deleting_the_database_changes_nobody_s_access(monkeypatch, tmp_path):
    ds = await gated_ds(monkeypatch, tmp_path)
    get_sign_in_log(ds).record("xmember", "login_success")
    db_file = tmp_path / "auth.db"
    assert db_file.exists()
    cookies = own_cookie(ds, "xmember")
    assert (await ds.client.get("/lake/patrons", cookies=cookies)).status_code == 200
    db_file.unlink()
    assert (await ds.client.get("/lake/patrons", cookies=cookies)).status_code == 200
    # Control: someone not in the group is refused, with or without the file.
    assert (await ds.client.get("/lake/patrons", cookies=own_cookie(ds, "xstaff"))).status_code == 403


@pytest.mark.asyncio
async def test_signing_in_and_out_writes_the_log(monkeypatch, tmp_path):
    from .helpers import install_sierra, sign_in

    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    install_sierra(ds)
    _, cookie = await sign_in(ds, "xmember")
    await ds.client.post("/-/sierra-auth/logout", cookies={"ds_sierra_auth": cookie})
    conn = sqlite3.connect(tmp_path / "auth.db")
    events = [r[0] for r in conn.execute("SELECT event FROM auth_log ORDER BY id")]
    conn.close()
    assert events == ["login_success", "logout"]


@pytest.mark.parametrize("mode", ["PERSIST", "TRUNCATE"])
def test_a_v2_database_with_a_kept_journal_is_scrubbed_too(tmp_path, mode):
    path = tmp_path / "log.db"
    conn = plant_v2(path, mode=mode)
    conn.execute("UPDATE users SET password_hash = 'x'")  # the journal now holds the page with the hash
    conn.commit()
    conn.close()
    journal = tmp_path / "log.db-journal"
    if mode == "PERSIST":
        # Control: the hash survives in the kept journal file, so its absence below means something.
        assert journal.exists() and b"scrypt$" in journal.read_bytes()
    SignInLog(path)
    assert version(path) == 3
    assert b"scrypt$" not in leftover_bytes(path)
    assert not journal.exists()


def test_a_busy_write_ahead_log_stops_the_upgrade_and_the_next_try_finishes_it(tmp_path, monkeypatch):
    path = tmp_path / "log.db"
    other = plant_v2(path, wal=True)
    reader = sqlite3.connect(path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM auth_log").fetchone()  # holds a read mark on the log
    monkeypatch.setattr(sil, "BUSY_TIMEOUT", 0.1)
    with pytest.raises(ScrubIncomplete):
        SignInLog(path)
    assert b"scrypt$" in leftover_bytes(path)  # the old frames are still there
    check = sqlite3.connect(path)
    assert check.execute("SELECT version FROM _schema_version").fetchone()[0] == 2  # not called done
    check.close()
    reader.execute("COMMIT")
    reader.close()
    SignInLog(path)  # the retry
    assert version(path) == 3
    assert b"scrypt$" not in leftover_bytes(path)
    other.close()


@pytest.mark.parametrize("how", ["rows deleted", "table dropped"])
def test_hash_bytes_left_on_freed_pages_before_the_upgrade_are_scrubbed(tmp_path, how):
    path = tmp_path / "log.db"
    conn = plant_v2(path)
    conn.executemany(
        "INSERT INTO users (sierra_login, password_hash) VALUES (?, ?)",
        [(f"xghost{i}", HASH + str(i)) for i in range(400)],
    )
    conn.commit()
    if how == "rows deleted":
        conn.execute("DELETE FROM users")
    else:
        conn.execute("DROP TABLE users")
    conn.commit()
    assert conn.execute("PRAGMA freelist_count").fetchone()[0] > 0  # control: free pages exist
    conn.close()
    assert leftover_bytes(path).count(b"scrypt$") >= 400  # control: the hashes are still on disk
    SignInLog(path)
    assert leftover_bytes(path).count(b"scrypt$") == 0


def test_opening_a_scrubbed_file_writes_nothing(tmp_path):
    path = tmp_path / "log.db"
    plant_v2(path).close()
    SignInLog(path)
    before = (path.stat().st_mtime_ns, path.read_bytes())
    SignInLog(path)
    assert (path.stat().st_mtime_ns, path.read_bytes()) == before


def test_record_after_the_file_is_deleted_rebuilds_the_log(tmp_path):
    path = tmp_path / "log.db"
    log = SignInLog(path)
    log.record("xmember", "login_success")
    path.unlink()
    log.record("xmember", "logout")
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT event FROM auth_log").fetchall() == [("logout",)]
    conn.close()


@pytest.mark.asyncio
async def test_startup_scrubs_a_v2_file_with_no_sign_in(monkeypatch, tmp_path):
    plant_v2(tmp_path / "auth.db").close()
    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    assert b"scrypt$" not in leftover_bytes(tmp_path / "auth.db")
    assert version(tmp_path / "auth.db") == 3


@pytest.mark.asyncio
async def test_startup_with_a_fresh_path_starts(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    assert tables(tmp_path / "auth.db") == {"_schema_version", "auth_log"}


@pytest.mark.asyncio
async def test_startup_stops_when_the_log_cannot_be_opened(monkeypatch, tmp_path):
    from datasette.utils import StartupError

    ds = make_ds(monkeypatch, tmp_path)
    monkeypatch.setenv("SIERRA_AUTH_DB_PATH", str(tmp_path / "no-such-dir" / "auth.db"))
    with pytest.raises(StartupError, match="SIERRA_AUTH_DB_PATH"):
        await ds.invoke_startup()


# D1: only a file that says it is a v1 or v2 sign-in log loses its user and role tables.


def plant_product(path):
    """A made-up product database that happens to have tables named users and roles, and no version row."""
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'made-up reader')")
    conn.execute("CREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT)")
    conn.commit()
    conn.close()


@pytest.mark.parametrize("version_table", ["none", "empty"])
def test_a_file_with_old_table_names_and_no_version_is_left_alone(tmp_path, version_table):
    path = tmp_path / "product.db"
    plant_product(path)
    if version_table == "empty":
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE _schema_version (version INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()
    before = path.read_bytes()
    with pytest.raises(sil.NotASignInLog) as e:
        SignInLog(path)
    assert str(path) in str(e.value)
    assert path.read_bytes() == before  # nothing changed
    assert {"users", "roles", "books"} <= tables(path)


@pytest.mark.parametrize("old", [1, 2])
def test_a_v1_or_v2_file_is_upgraded(tmp_path, old):
    """The twin: the same retired tables, in a file whose version row says 1 or 2, are dropped."""
    path = tmp_path / "log.db"
    conn = plant_v2(path)
    conn.execute("UPDATE _schema_version SET version = ?", (old,))
    conn.commit()
    conn.close()
    SignInLog(path)
    assert tables(path) == {"_schema_version", "auth_log"}
    assert version(path) == 3


def test_a_file_with_no_old_tables_and_no_version_gets_the_log(tmp_path):
    path = tmp_path / "log.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()
    SignInLog(path)
    assert tables(path) == {"_schema_version", "auth_log", "notes"}


@pytest.mark.asyncio
async def test_startup_stops_on_a_file_that_is_not_a_sign_in_log(monkeypatch, tmp_path):
    from datasette.utils import StartupError

    path = tmp_path / "product.db"
    plant_product(path)
    before = path.read_bytes()
    ds = make_ds(monkeypatch, tmp_path)
    monkeypatch.setenv("SIERRA_AUTH_DB_PATH", str(path))
    with pytest.raises(StartupError) as e:
        await ds.invoke_startup()
    assert str(path) in str(e.value) and "SIERRA_AUTH_DB_PATH" in str(e.value)
    assert path.read_bytes() == before
    # Twin: the same product, the log at its own path, starts.
    twin = make_ds(monkeypatch, tmp_path)  # SIERRA_AUTH_DB_PATH back at auth.db
    await twin.invoke_startup()
    assert path.read_bytes() == before
