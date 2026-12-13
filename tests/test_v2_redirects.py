"""v0.2.0: every redirect and link honours base_url."""

import pytest

from datasette_sierra_ils_auth import menu_links

from .helpers import SIERRA_PW, install_sierra, make_ds, post_login

pytestmark = pytest.mark.asyncio

BASE = {"base_url": "/alt-review/"}


async def test_login_success_redirects_under_base_url(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path, settings=BASE)
    await ds.invoke_startup()
    install_sierra(ds)
    r = await post_login(ds, "xmember", SIERRA_PW)
    assert r.headers["location"] == "/alt-review/"


async def test_login_redirect_env_is_relative_to_base_url(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path, settings=BASE)
    monkeypatch.setenv("SIERRA_AUTH_LOGIN_REDIRECT", "/review/queue")
    await ds.invoke_startup()
    install_sierra(ds)
    r = await post_login(ds, "xmember", SIERRA_PW)
    assert r.headers["location"] == "/alt-review/review/queue"


async def test_logout_and_admin_bounce_stay_under_base_url(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path, settings=BASE)
    await ds.invoke_startup()
    out = await ds.client.get("/-/sierra-auth/logout", follow_redirects=False)
    assert out.headers["location"] == "/alt-review/"
    for page in ("/-/sierra-auth/admin/users", "/-/sierra-auth/admin/users/1"):
        r = await ds.client.get(page, follow_redirects=False)
        assert r.headers["location"] == "/alt-review/-/sierra-auth/login"


async def test_every_menu_link_is_under_base_url(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path, settings=BASE)
    await ds.invoke_startup()
    admin_actor = {"id": "admin", "roles": ["admin"], "_permissions": []}
    menu = [l["href"] for l in menu_links(ds, actor=admin_actor, request=None)]
    assert len(menu) == 2 and all(h.startswith("/alt-review/") for h in menu)
    anon = [l["href"] for l in menu_links(ds, actor=None, request=None)]
    assert anon == ["/alt-review/-/sierra-auth/login"]
