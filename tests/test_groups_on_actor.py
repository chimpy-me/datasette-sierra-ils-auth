"""A signed-in person's groups come from the staff-groups file, on every request."""

import sqlite3
import time
from datetime import datetime, timedelta, timezone

import pytest

from datasette_sierra_ils_auth import COOKIE_MAX_AGE, COOKIE_NAME, COOKIE_NAMESPACE

from .groups_fixture import make_doc, write_doc
from .helpers import LEAVE_OUT, install_sierra, make_ds, own_cookie, sign_in

pytestmark = pytest.mark.asyncio


async def started(monkeypatch, tmp_path, **kw):
    ds = make_ds(monkeypatch, tmp_path, **kw)
    await ds.invoke_startup()
    return ds


async def actor_for(ds, cookies=None, headers=None):
    r = await ds.client.get("/-/actor.json", cookies=cookies, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["actor"]


async def test_groups_are_in_groups_and_nowhere_else(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    actor = await actor_for(ds, own_cookie(ds, "xadmin"))
    assert actor == {"id": "xadmin", "display_name": "xadmin", "groups": ["admin", "staff"]}
    assert "roles" not in actor and "_permissions" not in actor


async def test_not_in_the_file_is_nobody(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    assert (await actor_for(ds, own_cookie(ds, "xmember")))["groups"] == ["patron-data", "staff"]
    assert await actor_for(ds, own_cookie(ds, "xghost")) is None


async def test_unusable_file_keeps_a_signed_in_person_at_staff(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    cookie = own_cookie(ds, "xadmin")
    assert "admin" in (await actor_for(ds, cookie))["groups"]
    (tmp_path / "staff-groups.json").unlink()
    assert (await actor_for(ds, cookie))["groups"] == ["staff"]
    assert await actor_for(ds) is None  # still nobody without a cookie


async def test_a_deeply_nested_file_is_unusable_not_a_crash(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    cookie = own_cookie(ds, "xstaff")
    assert (await actor_for(ds, cookie))["groups"] == ["staff"]  # twin: the good file
    (tmp_path / "staff-groups.json").write_text("[" * 100_000)
    assert (await actor_for(ds, cookie))["groups"] == ["staff"]  # unusable: kept at staff, no 500
    page = await ds.client.get("/-/sierra-auth/login")
    assert page.status_code == 200 and "Sign-in is closed" in page.text


# C1: in the UNUSABLE state a person keeps `staff` only if they held it when they signed in.


@pytest.mark.parametrize("staff", [False, LEAVE_OUT, "yes", 1], ids=["false", "absent", "text", "one"])
async def test_unusable_file_gives_no_groups_without_the_staff_flag(monkeypatch, tmp_path, staff):
    ds = await started(monkeypatch, tmp_path, doc=None)
    assert await actor_for(ds, own_cookie(ds, "xmember", staff=staff)) == {
        "id": "xmember", "display_name": "xmember", "groups": []}
    # Twin, same set-up: the flag true keeps staff.
    assert (await actor_for(ds, own_cookie(ds, "xmember", staff=True)))["groups"] == ["staff"]


async def test_a_login_listed_without_staff_does_not_gain_it_when_the_file_breaks(monkeypatch, tmp_path):
    doc = make_doc()
    doc["principals"][0]["groups"] = doc["principals"][0]["groups"][1:]  # xmember: patron-data, no staff
    ds = await started(monkeypatch, tmp_path, doc=doc)
    install_sierra(ds)
    member, member_cookie = await sign_in(ds, "xmember")
    staff, staff_cookie = await sign_in(ds, "xstaff")
    assert (member["groups"], staff["groups"]) == (["patron-data"], ["staff"])
    (tmp_path / "staff-groups.json").unlink()
    assert (await actor_for(ds, {COOKIE_NAME: member_cookie}))["groups"] == []
    assert (await actor_for(ds, {COOKIE_NAME: staff_cookie}))["groups"] == ["staff"]  # twin


# C2: a cookie made for another identity system is nobody.


@pytest.mark.parametrize("file", ["good", "missing"])
async def test_a_cookie_from_a_product_with_another_system_is_nobody(monkeypatch, tmp_path, file):
    ds = await started(monkeypatch, tmp_path, doc=make_doc() if file == "good" else None)
    assert await actor_for(ds, own_cookie(ds, "xmember", system="koha")) is None
    assert await actor_for(ds, own_cookie(ds, "xmember", system=LEAVE_OUT)) is None
    assert await actor_for(ds, own_cookie(ds, "xmember", system="sierra")) is not None  # twin


async def test_a_product_with_another_system_takes_its_own_cookies_only(monkeypatch, tmp_path):
    doc = make_doc()
    doc["principals"][2]["identities"] = [{"system": "koha", "name": "xstaff"}]
    ds = await started(monkeypatch, tmp_path, doc=doc, system="koha")
    assert await actor_for(ds, own_cookie(ds, "xstaff", system="sierra")) is None
    assert (await actor_for(ds, own_cookie(ds, "xstaff", system="koha")))["groups"] == ["staff"]  # twin


async def test_stale_file_gives_staff_only(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    write_doc(tmp_path / "staff-groups.json", make_doc(), checked_at=datetime.now(timezone.utc) - timedelta(days=4))
    assert (await actor_for(ds, own_cookie(ds, "xadmin")))["groups"] == ["staff"]
    assert await actor_for(ds, own_cookie(ds, "xghost")) is None


async def test_a_lost_group_is_gone_on_the_next_request(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    cookie = own_cookie(ds, "xmember")
    assert (await actor_for(ds, cookie))["groups"] == ["patron-data", "staff"]
    doc = make_doc()
    doc["principals"][0]["groups"] = doc["principals"][0]["groups"][:1]  # staff only
    tmp = tmp_path / "next.json"
    write_doc(tmp, doc)
    tmp.replace(tmp_path / "staff-groups.json")
    assert (await actor_for(ds, cookie))["groups"] == ["staff"]


@pytest.mark.parametrize("file", ["good", "missing"])
async def test_a_0_3_cookie_is_nobody_even_with_no_file(monkeypatch, tmp_path, file):
    ds = await started(monkeypatch, tmp_path, doc=make_doc() if file == "good" else None)
    old = {COOKIE_NAME: ds.sign({"id": "xmember", "ts": time.time()}, "sierra-auth")}
    assert await actor_for(ds, old) is None
    assert await actor_for(ds, own_cookie(ds, "xmember")) is not None  # same set-up, new cookie


@pytest.mark.parametrize("file", ["good", "missing"])
async def test_a_cookie_from_the_other_environment_is_nobody(monkeypatch, tmp_path, file):
    ds = await started(monkeypatch, tmp_path, doc=make_doc() if file == "good" else None)
    assert await actor_for(ds, own_cookie(ds, "xmember", env="prod")) is None
    assert await actor_for(ds, own_cookie(ds, "xmember", env="dev")) is not None


async def test_a_cookie_with_no_environment_is_nobody(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    bare = {COOKIE_NAME: ds.sign({"id": "xmember", "ts": time.time(), "system": "sierra", "staff": True}, COOKIE_NAMESPACE)}
    assert await actor_for(ds, bare) is None
    assert await actor_for(ds, own_cookie(ds, "xmember")) is not None


async def test_expired_session_is_nobody(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    now = time.time()
    assert await actor_for(ds, own_cookie(ds, "xmember", ts=now - COOKIE_MAX_AGE - 5)) is None
    assert await actor_for(ds, own_cookie(ds, "xmember", ts=now - COOKIE_MAX_AGE + 60)) is not None


async def test_a_session_from_the_future_is_nobody(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    now = time.time()
    assert await actor_for(ds, own_cookie(ds, "xmember", ts=now + 3600)) is None
    assert await actor_for(ds, own_cookie(ds, "xmember", ts=now + 30)) is not None


@pytest.mark.parametrize(
    "payload",
    [
        "xmember",
        ["xmember"],
        {},
        {"id": 5, "ts": 1},
        {"id": "xmember"},
        {"id": "xmember", "ts": "soon"},
        {"id": "xmember", "ts": True, "env": "dev"},
        {"id": "", "ts": "now", "env": "dev"},
        {"id": "xmember", "ts": "now", "env": None},
        {"id": "xmember", "ts": float("nan"), "env": "dev"},
        {"id": "xmember", "ts": 10**400, "env": "dev", "system": "sierra", "staff": True},
        {"id": "xmember", "ts": -(10**400), "env": "dev", "system": "sierra", "staff": True},
        {"id": "xmember", "ts": "now", "env": "dev", "staff": True},
        {"id": "xmember", "ts": "now", "env": "dev", "system": "SIERRA", "staff": True},
        {"id": "xmember", "ts": "now", "env": "dev", "system": None, "staff": True},
    ],
)
async def test_odd_cookie_contents_are_nobody(monkeypatch, tmp_path, payload):
    ds = await started(monkeypatch, tmp_path)
    if isinstance(payload, dict) and payload.get("ts") == "now":
        payload = {**payload, "ts": time.time()}
    r = await ds.client.get("/-/actor.json", cookies={COOKIE_NAME: ds.sign(payload, COOKIE_NAMESPACE)})
    assert r.status_code == 200
    assert r.json()["actor"] is None
    good = {"id": "xmember", "ts": time.time(), "env": "dev", "system": "sierra", "staff": True}
    assert await actor_for(ds, {COOKIE_NAME: ds.sign(good, COOKIE_NAMESPACE)}) is not None


async def test_a_signed_token_is_nobody(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    token = "dstok_" + ds.sign({"a": "xmember", "t": int(time.time())}, namespace="token")
    r = await ds.client.get("/-/actor.json", headers={"Authorization": f"Bearer {token}"})
    # Datasette 1.0a48 with allow_signed_tokens off refuses the request outright (401) and names no actor.
    assert r.status_code == 401
    assert r.json().get("actor") is None
    assert await actor_for(ds, own_cookie(ds, "xmember")) is not None


# The gate: a table open only to a group, beside an open table, with free-form SQL off.

TABLE_PATHS = ["", ".json", ".csv", "/1", "/1.json"]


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


async def gated_ds(monkeypatch, tmp_path):
    """Attached immutable (as `datasette -i`): Datasette refuses to download a mutable file whatever the permissions."""
    config = {"databases": {"lake": {"allow_sql": False, "tables": {"patrons": {"allow": {"groups": "patron-data"}}}}}}
    return await started(monkeypatch, tmp_path, immutables=[str(lake_db(tmp_path))], config=config)


async def get(ds, path, who):
    return await ds.client.get(path, cookies=own_cookie(ds, who) if who else None)


async def test_the_gate_lets_a_member_in_and_no_one_else(monkeypatch, tmp_path):
    ds = await gated_ds(monkeypatch, tmp_path)
    for suffix in TABLE_PATHS:
        path = "/lake/patrons" + suffix
        assert (await get(ds, path, "xmember")).status_code == 200, path
        for who in ("xstaff", "xghost", "xlapsed", None):
            assert (await get(ds, path, who)).status_code == 403, (path, who)

    assert "patrons" in (await get(ds, "/lake", "xmember")).text
    for who in ("xstaff", "xghost", "xlapsed", None):
        page = await get(ds, "/lake", who)
        assert page.status_code == 200 and "open_list" in page.text
        assert "patrons" not in page.text, who

    for who in ("xstaff", None):
        assert (await get(ds, "/lake/-/query?sql=select+*+from+patrons", who)).status_code == 403, who
        assert (await get(ds, "/lake.db", who)).status_code == 403, who

    for who in ("xmember", "xstaff", "xghost", "xlapsed", None):
        assert (await get(ds, "/lake/open_list.json", who)).status_code == 200, who


async def test_the_same_file_downloads_when_nothing_is_gated(monkeypatch, tmp_path):
    """The control for the 403 on /lake.db above: the same immutable file, nothing gated, downloads allowed."""
    ds = await started(monkeypatch, tmp_path, immutables=[str(lake_db(tmp_path))],
                       settings={"default_allow_download": True})
    for who in ("xstaff", None):
        r = await get(ds, "/lake.db", who)
        assert r.status_code == 200 and b"made-up patron" in r.content, who
