"""Tests for views.py - login and logout flows."""

import pytest

from datasette_sierra_ils_auth import COOKIE_NAME, COOKIE_NAMESPACE, views

from .groups_fixture import make_doc
from .helpers import SIERRA_PW, FakeSierra, hrefs, install_sierra, make_ds, own_cookie, post_login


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


def cookie_header(response, name=COOKIE_NAME):
    return next((v for v in response.headers.get_list("set-cookie") if v.startswith(f"{name}=")), None)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["HEAD", "OPTIONS"])
async def test_only_a_post_is_a_sign_in_attempt(ds, method):
    """Datasette lets another site's HEAD and OPTIONS through, so they must not count towards the lockout."""
    await ds.invoke_startup()
    install_sierra(ds)
    for _ in range(6):
        r = await ds.client.request(method, "/-/sierra-auth/login", headers={"Sec-Fetch-Site": "cross-site"})
        assert r.status_code == 200
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302
    # Twin: the lockout itself works, so the sign-in above could have been refused.
    for _ in range(5):
        assert (await post_login(ds, "", "")).status_code == 400
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 429


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH"])
async def test_only_a_post_signs_out(ds, method):
    await ds.invoke_startup()
    r = await ds.client.request(method, LOGOUT, cookies=own_cookie(ds, "xmember"), follow_redirects=False)
    assert cookie_header(r) is None
    assert cookie_header(await ds.client.post(LOGOUT, cookies=own_cookie(ds, "xmember"), follow_redirects=False))


@pytest.mark.asyncio
async def test_sign_out_clears_the_same_cookie_sign_in_set(monkeypatch, tmp_path):
    """Same name, path and Secure: a browser ignores a clearing cookie named `__Host-...` that is not Secure."""
    monkeypatch.setattr(views, "COOKIE_NAME", "__Host-staff")
    ds = make_ds(monkeypatch, tmp_path, settings={"base_url": "/practice/"})
    await ds.invoke_startup()
    install_sierra(ds)
    made = cookie_header(await post_login(ds, "xmember", SIERRA_PW), "__Host-staff")
    cleared = cookie_header(await ds.client.post(LOGOUT, follow_redirects=False), "__Host-staff")
    attributes = lambda header: {p.strip() for p in header.split(";")[1:]} & {"Path=/", "Secure", "HttpOnly", "SameSite=lax"}
    assert attributes(made) == attributes(cleared) == {"Path=/", "Secure", "HttpOnly", "SameSite=lax"}
    assert "Max-Age=0" in cleared


@pytest.mark.asyncio
@pytest.mark.parametrize("why", ["root mode", "not in the file"])
async def test_a_person_who_is_nobody_for_now_can_still_clear_their_cookie(ds, why):
    """Otherwise the session comes back, perhaps to someone else at a shared computer, when the cause goes away."""
    await ds.invoke_startup()
    cookies = own_cookie(ds, "xghost" if why == "not in the file" else "xmember")
    ds.root_enabled = why == "root mode"
    home = await ds.client.get("/", cookies=cookies)
    assert LOGOUT in hrefs(home.text) and "/-/sierra-auth/login" in hrefs(home.text)
    page = await ds.client.get(LOGOUT, cookies=cookies, follow_redirects=False)
    assert page.status_code == 200
    assert "not signed in" in page.text and '<form class="core" method="post">' in page.text
    assert clears_cookie(await ds.client.post(LOGOUT, cookies=cookies, follow_redirects=False))
    # With no cookie there is nothing to clear, and the menu offers only Log in.
    assert LOGOUT not in hrefs((await ds.client.get("/")).text)


@pytest.mark.asyncio
async def test_a_leftover_ds_actor_cookie_adds_no_second_log_out(ds):
    """The --root link sets one. Datasette's own Log out would clear only that and leave the person signed in."""
    await ds.invoke_startup()
    page = (await ds.client.get("/", cookies={**own_cookie(ds, "xmember"), "ds_actor": "left-over"})).text
    assert LOGOUT in hrefs(page)
    assert 'action="/-/logout"' not in page


@pytest.mark.asyncio
async def test_the_logout_page_escapes_the_login(monkeypatch, tmp_path):
    doc = make_doc()
    next(p for p in doc["principals"] if p["identities"][0]["name"] == "xmember")["identities"][0]["name"] = "x<i>m"
    ds = make_ds(monkeypatch, tmp_path, doc)
    await ds.invoke_startup()
    page = await ds.client.get(LOGOUT, cookies=own_cookie(ds, "x<i>m"))
    assert "x&lt;i&gt;m" in page.text and "x<i>m" not in page.text


@pytest.mark.asyncio
async def test_the_login_form_is_labelled_for_browsers_and_screen_readers(ds):
    await ds.invoke_startup()
    page = (await ds.client.get("/-/sierra-auth/login")).text
    assert '<form class="core" method="post">' in page and ".core input[type=password]" in page
    assert 'autocomplete="current-password"' in page
    assert 'role="alert"' not in page
    assert 'role="alert"' in (await post_login(ds, "", "")).text
