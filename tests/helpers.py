"""Shared helpers for the add-on's tests."""

import re
import sqlite3
import time

from datasette.app import Datasette

from datasette_sierra_ils_auth import COOKIE_NAME, COOKIE_NAMESPACE

from .groups_fixture import make_doc, write_doc

SIERRA_PW = "made-up-pw 1"  # the stand-in Sierra accepts this password, spaces included
GROUPS_FILE = "staff-groups.json"
_DEFAULT = object()


def make_ds(
    monkeypatch,
    tmp_path,
    doc=_DEFAULT,
    *,
    settings=None,
    config=None,
    files=None,
    immutables=None,
    crossdb=False,
    **plugin_config,
):
    """A Datasette on a fresh auth DB; call `await ds.invoke_startup()` after.

    The groups file is `tmp_path/staff-groups.json`, written from `doc` (default
    `make_doc()`); `doc=None` leaves it missing. Plugin settings default to that
    file and environment "dev"; pass one as None to leave it out. Signed tokens
    and database downloads are off unless `settings` says otherwise, as a product
    with a gated table needs. `config` is merged into the Datasette configuration
    (for "databases" and top-level "allow_sql"). `files` are attached mutable,
    `immutables` immutable (as `datasette -i`).
    """
    for var in ("SIERRA_API_BASE", "SIERRA_CLIENT_KEY", "SIERRA_CLIENT_SECRET",
                "SIERRA_AUTH_LOGIN_REDIRECT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SIERRA_AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.delenv("SIERRA_AUTH_ADMIN_PASSWORD", raising=False)
    path = tmp_path / GROUPS_FILE
    if doc is _DEFAULT:
        doc = make_doc()
    if doc is not None:
        write_doc(path, doc)
    plugin = {"groups_path": str(path), "environment": "dev", **plugin_config}
    plugin = {k: v for k, v in plugin.items() if v is not None}
    full = {**(config or {}), "plugins": {"datasette-sierra-ils-auth": plugin}}
    return Datasette(
        files or [],
        immutables=immutables or [],
        memory=True,
        crossdb=crossdb,
        config=full,
        settings={"allow_signed_tokens": False, "default_allow_download": False, **(settings or {})},
    )


def make_lake(path, view=False):
    """A made-up database: `patrons` (to be gated) and `open_list`; with `view`, also `v_patrons` over patrons."""
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE patrons (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO patrons VALUES (1, 'made-up patron')")
    conn.execute("CREATE TABLE open_list (id INTEGER PRIMARY KEY, title TEXT)")
    conn.execute("INSERT INTO open_list VALUES (1, 'made-up title')")
    if view:
        conn.execute("CREATE VIEW v_patrons AS SELECT * FROM patrons")
    conn.commit()
    conn.close()
    return path


LEAVE_OUT = object()


def own_cookie(ds, name, ts=None, env=None, *, staff=True, system="sierra") -> dict:
    """The add-on's own session cookie for `name`, signed as a test needs it.

    By default it is what signing in gives a person the file lists with `staff`,
    on the product with system "sierra". Pass LEAVE_OUT to leave a field out.
    """
    payload = {
        "id": name,
        "ts": time.time() if ts is None else ts,
        "env": "dev" if env is None else env,
        "system": system,
        "staff": staff,
    }
    payload = {k: v for k, v in payload.items() if v is not LEAVE_OUT}
    return {COOKIE_NAME: ds.sign(payload, COOKIE_NAMESPACE)}


class FakeResponse:
    def __init__(self, status_code, body=None):
        self.status_code = status_code
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("no body")
        return self._body


class FakeSierra:
    """Stand-in for the Sierra client: records every call.

    Accepts SIERRA_PW for any login (204); anything else gets 400 with code 108.
    `status`/`body` force one answer; `error` makes every call raise.
    """

    def __init__(self, password=SIERRA_PW, status=None, body=None, error=None):
        self.password, self.status, self.body, self.error = password, status, body, error
        self.calls = []

    async def async_request(self, method, url, json=None):
        self.calls.append((method, url, json))
        if self.error:
            raise self.error
        if self.status is not None:
            return FakeResponse(self.status, self.body)
        if json and json.get("password") == self.password:
            return FakeResponse(204)
        return FakeResponse(400, {"code": 108, "specificCode": 0, "httpStatus": 400, "name": "Invalid credentials"})


def install_sierra(ds, client=None) -> FakeSierra:
    """Put a stand-in Sierra client where get_sierra_client reads it (after startup)."""
    ds._sierra_client = client or FakeSierra()
    return ds._sierra_client


async def post_login(ds, username, password, headers=None):
    return await ds.client.post(
        "/-/sierra-auth/login",
        data={"username": username, "password": password},
        follow_redirects=False,
        headers=headers,
    )


def session_cookie(response):
    for cookie in response.cookies.jar:
        if cookie.name == COOKIE_NAME:
            return cookie.value


async def sign_in(ds, username, password=SIERRA_PW):
    """Sign in through the real login view; return the actor Datasette sees."""
    r = await post_login(ds, username, password)
    assert r.status_code == 302, r.text
    cookie = session_cookie(r)
    assert cookie
    actor = await ds.client.get("/-/actor.json", cookies={COOKIE_NAME: cookie})
    return actor.json()["actor"], cookie


def hrefs(html):
    return re.findall(r'href="([^"]*)"', html)
