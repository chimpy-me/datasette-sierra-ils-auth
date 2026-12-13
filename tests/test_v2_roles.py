"""v0.2.0 database: roles seeded, v1 -> v2 migration. (Actor roles are gone; Task 6 removes the rest.)"""

import sqlite3

import pytest

from datasette_sierra_ils_auth.auth_db import AuthDB, SCHEMA_SQL, get_schema_version

from .helpers import auth_db_for, make_ds

pytestmark = pytest.mark.asyncio


async def test_fresh_v2_db_seeds_only_admin(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    db = auth_db_for(tmp_path)
    assert [r["name"] for r in db.list_roles()] == ["admin"]
    # no role other than admin holds view-instance (it would beat an instance allow:false)
    assert db.role_permissions("admin")  # admin has grants
    conn = db._connect()
    holders = [
        r[0]
        for r in conn.execute(
            "SELECT r.name FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
            "JOIN permissions p ON p.id=rp.permission_id WHERE p.name='view-instance'"
        )
    ]
    conn.close()
    assert holders == ["admin"]


V1_SEED = """
INSERT INTO roles (name, description, is_default) VALUES
    ('viewer', 'v', 1), ('staff', 's', 0), ('admin', 'a', 0);
INSERT INTO permissions (name) VALUES ('view-instance'), ('manage-users');
INSERT INTO role_permissions (role_id, permission_id)
    SELECT r.id, p.id FROM roles r, permissions p WHERE r.name='viewer' AND p.name='view-instance';
CREATE TABLE IF NOT EXISTS _schema_version (version INTEGER PRIMARY KEY);
INSERT INTO _schema_version VALUES (1);
"""


async def test_v1_database_migrates_to_v2(tmp_path):
    path = tmp_path / "v1.db"
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA_SQL)
    conn.executescript(V1_SEED)
    conn.execute("INSERT INTO users (sierra_login) VALUES ('old-user')")
    conn.execute("INSERT INTO user_roles (user_id, role_id) SELECT 1, id FROM roles WHERE name='viewer'")
    conn.commit()
    assert get_schema_version(conn) == 1
    conn.close()

    db = AuthDB(path)  # opens and migrates

    conn = sqlite3.connect(path)
    assert get_schema_version(conn) == 2
    conn.close()
    user = db.get_user("old-user")
    assert user["roles"] == ["viewer"]  # users and their grants kept
    roles = {r["name"]: r["is_default"] for r in db.list_roles()}
    assert set(roles) == {"viewer", "staff", "admin"}  # existing roles kept
    assert roles["viewer"] == 0  # no longer default
    assert db.role_permissions("viewer") == ["view-instance"]  # grants untouched


@pytest.mark.parametrize(
    "actor, expected",
    [
        (None, False),
        ({"id": "a", "roles": [], "_permissions": []}, True),
        ({"id": "a", "roles": ["r"], "_permissions": []}, False),
        ({"id": "a", "roles": [], "_permissions": ["p"]}, False),
        ({"id": "a", "roles": ["r"], "_permissions": ["p"]}, False),
    ],
)
async def test_has_no_role(actor, expected):
    from datasette_sierra_ils_auth import has_no_role

    assert has_no_role(actor) is expected
