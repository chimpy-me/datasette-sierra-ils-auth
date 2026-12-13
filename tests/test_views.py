"""Tests for views.py - login and logout flows."""

import pytest

from datasette_sierra_ils_auth import COOKIE_NAME, COOKIE_NAMESPACE

from .helpers import SIERRA_PW, FakeSierra, install_sierra, make_ds


@pytest.fixture
def ds(monkeypatch, tmp_path):
    return make_ds(monkeypatch, tmp_path)


@pytest.mark.asyncio
async def test_login_page_renders(ds):
    """GET /login should render the login form."""
    response = await ds.client.get("/-/sierra-auth/login")

    assert response.status_code == 200
    assert "Log in" in response.text
    assert "username" in response.text
    assert "password" in response.text


@pytest.mark.asyncio
async def test_login_requires_credentials(ds):
    """POST /login without credentials should show error."""
    response = await ds.client.post(
        "/-/sierra-auth/login",
        data={"username": "", "password": ""},
    )

    assert response.status_code == 400
    assert "required" in response.text.lower()


@pytest.mark.asyncio
async def test_login_without_sierra_config_shows_error(ds):
    await ds.invoke_startup()
    """POST /login without Sierra API configured should show error."""
    response = await ds.client.post(
        "/-/sierra-auth/login",
        data={"username": "testuser", "password": "testpass"},
    )

    assert response.status_code == 500
    assert "not configured" in response.text.lower()


@pytest.mark.asyncio
async def test_login_with_invalid_credentials(ds):
    """POST /login with a password Sierra refuses should show the error."""
    await ds.invoke_startup()
    install_sierra(ds)
    response = await ds.client.post(
        "/-/sierra-auth/login",
        data={"username": "xmember", "password": "badpass"},
    )

    assert response.status_code == 401
    assert "not right" in response.text


@pytest.mark.asyncio
async def test_login_success_sets_cookie(ds):
    """A good sign-in sets the add-on's cookie: new namespace, with the environment; it makes the person."""
    await ds.invoke_startup()
    install_sierra(ds)
    response = await ds.client.post(
        "/-/sierra-auth/login",
        data={"username": "xmember", "password": SIERRA_PW},
        follow_redirects=False,
    )

    assert response.status_code == 302  # Redirect after login
    cookie = next(c.value for c in response.cookies.jar if c.name == COOKIE_NAME)
    payload = ds.unsign(cookie, COOKIE_NAMESPACE)
    assert set(payload) == {"id", "ts", "env"}
    assert (payload["id"], payload["env"]) == ("xmember", "dev")
    actor = (await ds.client.get("/-/actor.json", cookies={COOKIE_NAME: cookie})).json()["actor"]
    assert actor["groups"] == ["patron-data", "staff"]


@pytest.mark.asyncio
async def test_login_makes_no_user_row(ds, tmp_path):
    """Signing in no longer creates a local user."""
    await ds.invoke_startup()
    install_sierra(ds)
    await ds.client.post(
        "/-/sierra-auth/login",
        data={"username": "xmember", "password": SIERRA_PW},
        follow_redirects=False,
    )
    from .helpers import auth_db_for

    assert auth_db_for(tmp_path).get_user("xmember") is None


@pytest.mark.asyncio
async def test_logout_redirects(ds):
    """Logout should redirect to home."""
    response = await ds.client.get("/-/sierra-auth/logout", follow_redirects=False)

    assert response.status_code == 302  # Redirect
    assert response.headers.get("location") == "/"


# Admin view tests

@pytest.mark.asyncio
async def test_admin_users_requires_login(ds):
    """Admin users page should redirect to login if not authenticated."""
    response = await ds.client.get("/-/sierra-auth/admin/users", follow_redirects=False)

    assert response.status_code == 302
    assert "login" in response.headers.get("location", "")


@pytest.mark.asyncio
async def test_admin_user_edit_requires_login(ds):
    """Admin user edit page should redirect to login if not authenticated."""
    response = await ds.client.get("/-/sierra-auth/admin/users/1", follow_redirects=False)

    assert response.status_code == 302
    assert "login" in response.headers.get("location", "")
