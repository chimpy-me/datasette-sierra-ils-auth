"""`superuser`: an extra, from a reviewed file, that opens the maintenance pages and nothing else."""

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from datasette_sierra_ils_auth import permission_resources_sql
from datasette_sierra_ils_auth.superusers import SUPERUSER_ACTIONS

from .groups_fixture import make_doc, write_doc
from .helpers import make_ds, own_cookie

pytestmark = pytest.mark.asyncio

MAINTENANCE_PAGES = ["/-/permissions", "/-/config.json"]
SUPERUSERS_FILE = "superusers.json"
ROW = {"patrons": {"id": 2, "name": "made-up patron 2"}, "open_list": {"id": 2, "title": "made-up title 2"}}
UPDATE = {"patrons": {"name": "changed"}, "open_list": {"title": "changed"}}


def superusers_doc(*names, system="sierra"):
    return {
        "contract": "staff-superusers",
        "version": "1.0.0",
        "superusers": [{"system": system, "name": n, "reason": "looks after the software"} for n in names],
    }


def write_superusers(tmp_path, doc):
    """Write via a temp file and a rename: a new file identity, so the reader's cache cannot serve the
    old content even when the new text has the same length and lands in the same mtime tick."""
    path = tmp_path / SUPERUSERS_FILE
    tmp = tmp_path / (SUPERUSERS_FILE + ".tmp")
    tmp.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    os.replace(tmp, path)
    return path


def lake_db(tmp_path):
    path = tmp_path / "lake.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE patrons (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO patrons VALUES (1, 'made-up patron')")
    conn.execute("CREATE TABLE open_list (id INTEGER PRIMARY KEY, title TEXT)")
    conn.execute("INSERT INTO open_list VALUES (1, 'made-up title')")
    conn.commit()
    conn.close()
    return path


def lake_config(**db_extra):
    return {
        "databases": {
            "lake": {"allow_sql": False, "tables": {"patrons": {"allow": {"groups": "patron-data"}}}, **db_extra}
        }
    }


async def started(monkeypatch, tmp_path, superusers=None, doc=None, config=None, **kw):
    """A writable, file-backed lake with a gated table; `superusers` (a doc or text) written if given."""
    if superusers is not None:
        write_superusers(tmp_path, superusers)
    ds = make_ds(
        monkeypatch,
        tmp_path,
        doc=make_doc() if doc is None else doc,
        files=[str(lake_db(tmp_path))],
        config=config or lake_config(),
        superusers_path=str(tmp_path / SUPERUSERS_FILE),
        **kw,
    )
    await ds.invoke_startup()
    return ds


async def get(ds, path, who):
    return await ds.client.get(path, cookies=own_cookie(ds, who) if who else None)


async def actor_for(ds, who):
    r = await get(ds, "/-/actor.json", who)
    assert r.status_code == 200, r.text
    return r.json()["actor"]


def count(tmp_path, table):
    conn = sqlite3.connect(tmp_path / "lake.db")
    try:
        return conn.execute(f"select count(*) from [{table}]").fetchone()[0]
    finally:
        conn.close()


async def post_json(ds, path, body, who):
    return await ds.client.post(
        path,
        content=json.dumps(body),
        headers={"Content-Type": "application/json"},
        cookies=own_cookie(ds, who),
    )


async def is_superuser_now(ds, who) -> bool:
    actor = await actor_for(ds, who)
    return actor is not None and actor.get("roles") == ["superuser"]


async def test_superuser_reaches_the_maintenance_pages(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path, superusers_doc("xsuper"))
    assert await actor_for(ds, "xsuper") == {
        "id": "xsuper",
        "display_name": "xsuper",
        "groups": ["staff"],
        "roles": ["superuser"],
    }
    for page in MAINTENANCE_PAGES:
        assert (await get(ds, page, "xsuper")).status_code == 200, page
        assert (await get(ds, page, "xstaff")).status_code == 403, page


async def test_admin_group_never_gives_superuser(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path, superusers_doc("xsuper"))
    actor = await actor_for(ds, "xadmin")
    assert "admin" in actor["groups"] and "roles" not in actor
    for page in MAINTENANCE_PAGES:
        assert (await get(ds, page, "xadmin")).status_code == 403, page
        assert (await get(ds, page, "xsuper")).status_code == 200, page


async def test_superuser_without_the_group_is_refused(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path, superusers_doc("xsuper"))
    assert await is_superuser_now(ds, "xsuper")
    for suffix in ["", ".json", ".csv", "/1", "/1.json"]:
        assert (await get(ds, "/lake/patrons" + suffix, "xsuper")).status_code == 403, suffix
        assert (await get(ds, "/lake/patrons" + suffix, "xmember")).status_code == 200, suffix


async def write_attempts(ds, table, who):
    """Insert, update and drop on `table`, sent the way the 1.0a48 write API expects."""
    return [
        await post_json(ds, f"/lake/{table}/-/insert", {"row": ROW[table]}, who),
        await post_json(ds, f"/lake/{table}/1/-/update", {"update": UPDATE[table]}, who),
        await post_json(ds, f"/lake/{table}/-/drop", {"confirm": True}, who),
    ]


@pytest.mark.parametrize("table", ["patrons", "open_list"])
async def test_superuser_cannot_write(monkeypatch, tmp_path, table):
    ds = await started(monkeypatch, tmp_path, superusers_doc("xsuper"))
    before = count(tmp_path, table)
    for r in await write_attempts(ds, table, "xsuper"):
        assert r.status_code == 403, (r.url, r.text)
        assert r.json()["ok"] is False  # Datasette's own refusal, not a CSRF page
    assert count(tmp_path, table) == before
    conn = sqlite3.connect(tmp_path / "lake.db")
    assert conn.execute(f"select * from [{table}] where id = 1").fetchone()[1].startswith("made-up")
    conn.close()
    # Same set-up: the superuser is let into a maintenance page.
    assert (await get(ds, "/-/permissions", "xsuper")).status_code == 200


async def test_the_same_write_requests_work_for_a_permitted_writer(monkeypatch, tmp_path):
    """The control for test_superuser_cannot_write: the request shape is right, so a 403 there means refused."""
    doc = make_doc()
    doc["groups"]["writers"] = {"sign_in_window_days": 30}
    doc["principals"][2]["groups"].append({"group": "writers", "via": "grant", "sign_in_window_days": 30})  # xstaff
    writers = {"groups": "writers"}
    config = lake_config(permissions={"insert-row": writers, "update-row": writers, "drop-table": writers})
    ds = await started(monkeypatch, tmp_path, superusers_doc("xsuper"), doc=doc, config=config)
    for r in await write_attempts(ds, "open_list", "xsuper"):
        assert r.status_code == 403, (r.url, r.text)
    insert, update, drop = await write_attempts(ds, "open_list", "xstaff")
    assert insert.status_code == 201, insert.text
    assert update.status_code == 200, update.text
    assert drop.status_code == 200, drop.text
    conn = sqlite3.connect(tmp_path / "lake.db")
    assert conn.execute("select count(*) from sqlite_master where name = 'open_list'").fetchone()[0] == 0
    conn.close()


async def test_superuser_cannot_make_a_token(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path, superusers_doc("xsuper"))
    assert await is_superuser_now(ds, "xsuper")
    assert (await get(ds, "/-/create-token", "xsuper")).status_code != 200
    r = await ds.client.post("/-/create-token", data={"expire_type": ""}, cookies=own_cookie(ds, "xsuper"))
    assert r.status_code != 200
    assert "dstok_" not in r.text
    # Same set-up: the superuser is let into a maintenance page.
    assert (await get(ds, "/-/permissions", "xsuper")).status_code == 200


async def test_no_action_outside_the_list_is_allowed(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path, superusers_doc("xsuper"))
    actor = await actor_for(ds, "xsuper")
    assert actor["roles"] == ["superuser"]
    names = set(ds.actions)
    assert set(SUPERUSER_ACTIONS) <= names
    # The loop below must cover the actions that matter, not an empty registry.
    assert {"view-table", "insert-row", "update-row", "drop-table", "execute-sql", "execute-write-sql"} <= names
    for name in sorted(names - set(SUPERUSER_ACTIONS)):
        assert permission_resources_sql(ds, actor, name) is None, name
    for name in SUPERUSER_ACTIONS:
        assert permission_resources_sql(ds, actor, name) is not None, name
        assert permission_resources_sql(ds, {**actor, "roles": []}, name) is None, name
        assert permission_resources_sql(ds, None, name) is None, name


async def test_superuser_not_in_the_groups_file_is_nobody(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path, superusers_doc("xghost", "xsuper"))
    assert await actor_for(ds, "xghost") is None
    for page in MAINTENANCE_PAGES:
        assert (await get(ds, page, "xghost")).status_code == 403, page
    assert await is_superuser_now(ds, "xsuper")


@pytest.mark.parametrize("state", ["stale", "unusable"])
async def test_superuser_lapses_when_the_groups_file_is_stale_or_unusable(monkeypatch, tmp_path, state):
    ds = await started(monkeypatch, tmp_path, superusers_doc("xsuper"))
    assert await is_superuser_now(ds, "xsuper")
    assert (await get(ds, "/-/permissions", "xsuper")).status_code == 200
    groups = tmp_path / "staff-groups.json"
    if state == "stale":
        write_doc(groups, make_doc(), checked_at=datetime.now(timezone.utc) - timedelta(days=4))
    else:
        groups.unlink()
    actor = await actor_for(ds, "xsuper")
    assert actor == {"id": "xsuper", "display_name": "xsuper", "groups": ["staff"]}
    for page in MAINTENANCE_PAGES:
        assert (await get(ds, page, "xsuper")).status_code == 403, page


@pytest.mark.parametrize(
    "bad",
    [
        "missing",
        "not JSON",
        {**superusers_doc("xsuper"), "contract": "staff-groups"},
        {**superusers_doc("xsuper"), "version": "2.0.0"},
        {**superusers_doc(), "superusers": [{"system": "sierra", "name": "xsuper"}]},
        {**superusers_doc(), "superusers": [{"system": "sierra", "name": "xsuper", "reason": ""}]},
        {**superusers_doc(), "superusers": [{"system": "sierra", "name": "xsuper", "reason": "   "}]},
        {**superusers_doc(), "superusers": {"xsuper": {"system": "sierra", "reason": "looks after the software"}}},
        "deeply nested",
    ],
    ids=["missing", "not-json", "wrong-contract", "version-2", "no-reason", "empty-reason", "blank-reason", "dict",
         "deeply-nested"],
)
async def test_a_bad_superusers_file_makes_nobody_superuser(monkeypatch, tmp_path, bad):
    text = {"not JSON": "{not json", "deeply nested": "[" * 100_000}
    ds = await started(monkeypatch, tmp_path, None if bad == "missing" else text.get(bad, bad) if isinstance(bad, str) else bad)
    assert await actor_for(ds, "xsuper") == {"id": "xsuper", "display_name": "xsuper", "groups": ["staff"]}
    for page in MAINTENANCE_PAGES:
        assert (await get(ds, page, "xsuper")).status_code == 403, page
    assert (await get(ds, "/lake/patrons", "xmember")).status_code == 200  # requests still answered
    # Same set-up, the file put right: re-read on change, and xsuper is a superuser.
    write_superusers(tmp_path, superusers_doc("xsuper", "xadmin") | {"note": "unknown fields are fine"})
    assert await is_superuser_now(ds, "xsuper")
    assert (await get(ds, "/-/permissions", "xsuper")).status_code == 200


async def test_a_superusers_check_that_runs_out_of_stack_makes_nobody_superuser(monkeypatch, tmp_path):
    """A RecursionError while checking (not only while decoding) makes nobody a superuser, not a 500."""
    from datasette_sierra_ils_auth import superusers

    ds = await started(monkeypatch, tmp_path, superusers_doc("xsuper"))
    assert await is_superuser_now(ds, "xsuper")  # twin: the same file, checked normally

    class TooDeep:
        def is_valid(self, doc):
            raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(superusers, "_validator", lambda: TooDeep())
    write_superusers(tmp_path, superusers_doc("xsuper", "xadmin"))  # a change, so the file is read again
    assert (await get(ds, "/-/permissions", "xsuper")).status_code == 403
    assert "roles" not in await actor_for(ds, "xsuper")


async def test_other_case_is_not_superuser(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path, superusers_doc("XSUPER"))
    assert "roles" not in await actor_for(ds, "xsuper")
    assert (await get(ds, "/-/permissions", "xsuper")).status_code == 403
    write_superusers(tmp_path, superusers_doc("xsuper", system="SIERRA"))
    assert "roles" not in await actor_for(ds, "xsuper")
    write_superusers(tmp_path, superusers_doc(" xsuper "))  # spaces at both ends are trimmed
    assert await is_superuser_now(ds, "xsuper")


async def test_no_superusers_path_means_nobody(monkeypatch, tmp_path):
    write_superusers(tmp_path, superusers_doc("xsuper"))
    ds = make_ds(monkeypatch, tmp_path, files=[str(lake_db(tmp_path))], config=lake_config())
    await ds.invoke_startup()
    assert "roles" not in await actor_for(ds, "xsuper")
    assert (await get(ds, "/-/permissions", "xsuper")).status_code == 403
    # Beside it: the same file named in the settings makes xsuper a superuser.
    again = tmp_path / "again"
    again.mkdir()
    ds2 = await started(monkeypatch, again, superusers_doc("xsuper"))
    assert await is_superuser_now(ds2, "xsuper")
