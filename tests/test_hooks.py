"""The actor_from_request hook, called directly."""

import time
from unittest.mock import MagicMock

import pytest

from datasette_sierra_ils_auth import COOKIE_NAME, COOKIE_NAMESPACE, actor_from_request, get_groups_file

from .groups_fixture import make_doc, write_doc
from .helpers import make_ds, own_cookie


@pytest.fixture
def ds(monkeypatch, tmp_path):
    return make_ds(monkeypatch, tmp_path)


def request_with(cookies):
    request = MagicMock()
    request.cookies = cookies
    return request


def test_returns_none_without_cookie(ds):
    assert actor_from_request(ds, request_with({})) is None


def test_returns_none_for_invalid_cookie(ds):
    assert actor_from_request(ds, request_with({COOKIE_NAME: "invalid-cookie-value"})) is None


def test_returns_none_for_a_cookie_signed_in_another_namespace(ds):
    payload = {"id": "xmember", "ts": time.time(), "env": "dev", "system": "sierra", "staff": True}
    assert actor_from_request(ds, request_with({COOKIE_NAME: ds.sign(payload, "sierra-auth")})) is None
    assert actor_from_request(ds, request_with({COOKIE_NAME: ds.sign(payload, COOKIE_NAMESPACE)})) is not None


def test_returns_actor_with_groups_for_valid_session(ds):
    actor = actor_from_request(ds, request_with(own_cookie(ds, "xmember")))
    assert actor == {"id": "xmember", "display_name": "xmember", "groups": ["patron-data", "staff"]}


@pytest.mark.parametrize("login", ["root", "xmember"])
def test_nobody_is_signed_in_while_root_mode_is_on(ds, login):
    """Set after startup, as `datasette serve --root` does (datasette/cli.py)."""
    doc = make_doc()
    if login == "root":
        member = next(p for p in doc["principals"] if p["identities"][0]["name"] == "xmember")
        member["identities"][0]["name"] = "root"
        write_doc(get_groups_file(ds).path, doc)
    request = request_with(own_cookie(ds, login))
    assert actor_from_request(ds, request)["id"] == login  # twin
    ds.root_enabled = True
    assert actor_from_request(ds, request) is None
    ds.root_enabled = False  # started again without --root: the cookie was not ended
    assert actor_from_request(ds, request)["id"] == login
