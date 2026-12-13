"""Tests for views.py - login and logout flows."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from datasette_sierra_ils_auth import COOKIE_NAME, COOKIE_NAMESPACE

from .helpers import auth_db_for, make_ds


@pytest.fixture
def ds(monkeypatch, tmp_path):
    return make_ds(monkeypatch, tmp_path)


@pytest.fixture
def mock_sierra_client():
    """Create a mock Sierra API client."""
    client = MagicMock()
    client.async_request = AsyncMock()
    return client


def sierra_says(client, status):
    response = MagicMock()
    response.status_code = status
    client.async_request.return_value = response
    return patch("datasette_sierra_ils_auth.views.get_sierra_client", return_value=client)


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
    """POST /login without Sierra API configured should show error."""
    response = await ds.client.post(
        "/-/sierra-auth/login",
        data={"username": "testuser", "password": "testpass"},
    )

    assert response.status_code == 500
    assert "not configured" in response.text.lower()


@pytest.mark.asyncio
async def test_login_with_invalid_credentials(ds, mock_sierra_client):
    """POST /login with invalid Sierra credentials should show error."""
    with sierra_says(mock_sierra_client, 401):
        response = await ds.client.post(
            "/-/sierra-auth/login",
            data={"username": "baduser", "password": "badpass"},
        )

    assert response.status_code == 401
    assert "invalid" in response.text.lower()


@pytest.mark.asyncio
async def test_login_success_sets_cookie(ds, mock_sierra_client):
    """A good sign-in sets the add-on's cookie: new namespace, with the environment; it makes the person."""
    with sierra_says(mock_sierra_client, 204):
        response = await ds.client.post(
            "/-/sierra-auth/login",
            data={"username": "xmember", "password": "goodpass"},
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
async def test_login_creates_user_on_first_login(ds, tmp_path, mock_sierra_client):
    """First successful login still creates a user row (until the sign-in log replaces the database)."""
    await ds.invoke_startup()
    with sierra_says(mock_sierra_client, 204):
        await ds.client.post(
            "/-/sierra-auth/login",
            data={"username": "newuser", "password": "pass"},
            follow_redirects=False,
        )

    user = auth_db_for(tmp_path).get_user("newuser")
    assert user is not None
    assert user["sierra_login"] == "newuser"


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
