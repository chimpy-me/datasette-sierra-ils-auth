"""Datasette's own `ds_actor` cookie plugin is switched off; only the add-on's cookie makes a person."""

import subprocess
import sys

import pytest

from .helpers import make_ds, own_cookie


async def actor_for(ds, cookies):
    r = await ds.client.get("/-/actor.json", cookies=cookies)
    assert r.status_code == 200, r.text
    return r.json()["actor"]


def test_the_add_on_s_hooks_are_registered():
    from datasette.plugins import pm

    names = [i.plugin_name for i in pm.hook.actor_from_request.get_hookimpls()]
    assert "sierra_ils_auth" in names
    assert "datasette.actor_auth_cookie" not in names


@pytest.mark.asyncio
async def test_own_cookie_makes_a_person(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    actor = await actor_for(ds, own_cookie(ds, "xadmin"))
    assert actor["id"] == "xadmin"


@pytest.mark.asyncio
async def test_signed_ds_actor_is_nobody(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    forged = {"ds_actor": ds.sign({"a": {"id": "xmember"}}, "actor")}
    assert await actor_for(ds, forged) is None


@pytest.mark.asyncio
async def test_string_actor_does_not_crash(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    r = await ds.client.get("/_memory", cookies={"ds_actor": ds.sign({"a": "xmember"}, "actor")})
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_malformed_expiry_does_not_crash(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    cookie = ds.sign({"a": {"id": "xmember"}, "e": "!!"}, "actor")
    r = await ds.client.get("/_memory", cookies={"ds_actor": cookie})
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_both_cookies_gives_our_person(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    await ds.invoke_startup()
    cookies = {"ds_actor": ds.sign({"a": {"id": "xmember"}}, "actor"), **own_cookie(ds, "xadmin")}
    assert (await actor_for(ds, cookies))["id"] == "xadmin"


CHECK = """
import {first}, {second}
from datasette.plugins import pm
print(pm.has_plugin("datasette.actor_auth_cookie"))
print(",".join(i.plugin_name for i in pm.hook.actor_from_request.get_hookimpls()))
"""


@pytest.mark.parametrize("first", ["datasette_sierra_ils_auth", "datasette.plugins"])
def test_fresh_process_either_import_order(first):
    second = "datasette.plugins" if first == "datasette_sierra_ils_auth" else "datasette_sierra_ils_auth"
    out = subprocess.run(
        [sys.executable, "-c", CHECK.format(first=first, second=second)],
        capture_output=True, text=True, check=True,
    ).stdout.split("\n")
    assert out[0] == "False"
    assert "sierra_ils_auth" in out[1].split(",")
    assert "datasette.actor_auth_cookie" not in out[1].split(",")
