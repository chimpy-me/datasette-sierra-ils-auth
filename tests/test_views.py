"""Tests for views.py - login and logout flows."""

import pytest

from datasette_sierra_ils_auth import COOKIE_NAME, COOKIE_NAMESPACE

from .helpers import SIERRA_PW, FakeSierra, install_sierra, make_ds, own_cookie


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
    assert set(payload) == {"id", "ts", "env", "system", "staff"}
    assert (payload["id"], payload["env"], payload["system"], payload["staff"]) == ("xmember", "dev", "sierra", True)
    actor = (await ds.client.get("/-/actor.json", cookies={COOKIE_NAME: cookie})).json()["actor"]
    assert actor["groups"] == ["patron-data", "staff"]


@pytest.mark.asyncio
async def test_logout_redirects(ds):
    """Signing out goes home."""
    response = await ds.client.post("/-/sierra-auth/logout", follow_redirects=False)

    assert response.status_code == 302  # Redirect
    assert response.headers.get("location") == "/"


LOGOUT = "/-/sierra-auth/logout"


def clears_cookie(response):
    return any(
        v.startswith(f'{COOKIE_NAME}="";') and "Max-Age=0" in v for v in response.headers.get_list("set-cookie")
    )


@pytest.mark.asyncio
async def test_opening_the_logout_address_signs_nobody_out(ds):
    """A link or an image on another site can make a browser open an address: that must not sign anyone out."""
    await ds.invoke_startup()
    cookies = own_cookie(ds, "xmember")
    page = await ds.client.get(LOGOUT, cookies=cookies, follow_redirects=False)
    assert page.status_code == 200
    assert "xmember" in page.text and '<form class="core" method="post">' in page.text
    assert not clears_cookie(page)
    # Signed out already: nothing to ask, so home.
    anon = await ds.client.get(LOGOUT, follow_redirects=False)
    assert anon.status_code == 302 and anon.headers["location"] == "/"
    # The button does sign out.
    out = await ds.client.post(LOGOUT, cookies=cookies, follow_redirects=False)
    assert out.status_code == 302 and clears_cookie(out)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers", [{"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://elsewhere.example"}], ids=["fetch-site", "origin"]
)
async def test_another_site_cannot_post_a_logout(ds, headers):
    """Datasette's own cross-site check refuses it; this pins that our route is behind it."""
    await ds.invoke_startup()
    cookies = own_cookie(ds, "xmember")
    refused = await ds.client.post(LOGOUT, cookies=cookies, headers=headers, follow_redirects=False)
    assert refused.status_code == 403 and not clears_cookie(refused)
    same = await ds.client.post(LOGOUT, cookies=cookies, headers={"Sec-Fetch-Site": "same-origin"}, follow_redirects=False)
    assert same.status_code == 302 and clears_cookie(same)
