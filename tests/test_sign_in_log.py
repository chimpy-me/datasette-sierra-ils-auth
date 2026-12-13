"""The database keeps only the sign-in log."""

import sqlite3

import pytest

from datasette_sierra_ils_auth import get_sign_in_log
from datasette_sierra_ils_auth.sign_in_log import SignInLog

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


def plant_v2(path, wal=False):
    """A v2 database with a log row, a user, a role grant and a password hash. Returns the open connection."""
    conn = sqlite3.connect(path)
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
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
    assert tables(path) == {"_schema_version", "auth_log"}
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
    await ds.client.get("/-/sierra-auth/logout", cookies={"ds_sierra_auth": cookie})
    conn = sqlite3.connect(tmp_path / "auth.db")
    events = [r[0] for r in conn.execute("SELECT event FROM auth_log ORDER BY id")]
    conn.close()
    assert events == ["login_success", "logout"]
