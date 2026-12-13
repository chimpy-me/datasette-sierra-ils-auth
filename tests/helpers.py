"""Shared helpers for the add-on's tests."""

import re
import time
from pathlib import Path

from datasette.app import Datasette

from datasette_sierra_ils_auth import COOKIE_NAME, COOKIE_NAMESPACE
from datasette_sierra_ils_auth.auth_db import AuthDB

from .groups_fixture import make_doc, write_doc

ADMIN_PW = "adminpw"
GROUPS_FILE = "staff-groups.json"
_DEFAULT = object()


def make_ds(
    monkeypatch, tmp_path, doc=_DEFAULT, *, settings=None, config=None, files=None, crossdb=False, **plugin_config
):
    """A Datasette on a fresh auth DB; call `await ds.invoke_startup()` after.

    The groups file is `tmp_path/staff-groups.json`, written from `doc` (default
    `make_doc()`); `doc=None` leaves it missing. Plugin settings default to that
    file and environment "dev"; pass one as None to leave it out. Signed tokens
    are off unless `settings` says otherwise. `config` is merged into the
    Datasette configuration (for "databases" and top-level "allow_sql").
    """
    for var in ("SIERRA_API_BASE", "SIERRA_CLIENT_KEY", "SIERRA_CLIENT_SECRET",
                "SIERRA_AUTH_LOGIN_REDIRECT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SIERRA_AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setenv("SIERRA_AUTH_ADMIN_PASSWORD", ADMIN_PW)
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
        memory=True,
        crossdb=crossdb,
        config=full,
        settings={"allow_signed_tokens": False, **(settings or {})},
    )


def own_cookie(ds, name, ts=None, env=None) -> dict:
    """The add-on's own session cookie for `name`, signed as a test needs it."""
    payload = {"id": name, "ts": time.time() if ts is None else ts, "env": "dev" if env is None else env}
    return {COOKIE_NAME: ds.sign(payload, COOKIE_NAMESPACE)}


def auth_db_for(tmp_path) -> AuthDB:
    return AuthDB(Path(tmp_path / "auth.db"))


def add_local_user(tmp_path, login, password):
    """A local-password account (no Sierra) with NO role, as a first sign-in would leave it."""
    db = auth_db_for(tmp_path)
    conn = db._connect()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO users (sierra_login, password_hash) VALUES (?, ?)",
            (login, AuthDB.hash_password(password)),
        )
        conn.commit()
    finally:
        conn.close()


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


async def sign_in(ds, username, password):
    """Sign in through the real login view; return the actor Datasette sees."""
    r = await post_login(ds, username, password)
    assert r.status_code == 302, r.text
    cookie = session_cookie(r)
    assert cookie
    actor = await ds.client.get("/-/actor.json", cookies={COOKIE_NAME: cookie})
    return actor.json()["actor"], cookie


def hrefs(html):
    return re.findall(r'href="([^"]*)"', html)
