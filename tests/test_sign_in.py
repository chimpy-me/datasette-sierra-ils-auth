"""Sign-in: Sierra says whether the password is right, then the staff-groups file says whether the login is listed."""

import re
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from datasette_sierra_ils_auth import COOKIE_NAME

from .groups_fixture import make_doc, write_doc
from .helpers import SIERRA_PW, FakeSierra, install_sierra, make_ds, post_login, session_cookie, sign_in

pytestmark = pytest.mark.asyncio

WRONG = "That login or password is not right. Capital letters matter in both."
REFUSED = (
    "Your password is right, but this login is not on the staff list for this site. "
    "If it should be, ask the ILS team."
)
CLOSED = "Sign-in is closed for now because the staff list is missing or cannot be used."
CLOSED_ROOT = (
    "Sign-in is closed for now because this site is running in a maintenance mode. Please tell the ILS team."
)


async def started(monkeypatch, tmp_path, **kw):
    ds = make_ds(monkeypatch, tmp_path, **kw)
    await ds.invoke_startup()
    return ds, install_sierra(ds)


def log_rows(tmp_path):
    conn = sqlite3.connect(tmp_path / "auth.db")
    try:
        return conn.execute("SELECT sierra_login, event, details FROM auth_log ORDER BY id").fetchall()
    finally:
        conn.close()


def text_of(response):
    return response.text.replace("&#39;", "'")


async def test_member_signs_in_and_has_groups(monkeypatch, tmp_path):
    ds, sierra = await started(monkeypatch, tmp_path)
    actor, _ = await sign_in(ds, "xmember")
    assert actor["id"] == "xmember"
    assert actor["groups"] == ["patron-data", "staff"]
    assert sierra.calls == [("POST", "users/validate", {"username": "xmember", "password": SIERRA_PW})]
    assert [r[1] for r in log_rows(tmp_path)] == ["login_success"]


@pytest.mark.parametrize(
    "case, name, password, status, event, words",
    [
        ("sierra refuses", "xmember", "wrong", 401, "login_failure", WRONG),
        ("not in the file", "xghost", SIERRA_PW, 403, "login_refused", REFUSED),
        ("file unusable", "xmember", SIERRA_PW, 503, "login_closed", CLOSED),
    ],
)
async def test_each_row_of_the_table(monkeypatch, tmp_path, case, name, password, status, event, words):
    ds, _ = await started(monkeypatch, tmp_path, doc=None if case == "file unusable" else make_doc())
    r = await post_login(ds, name, password)
    assert r.status_code == status
    assert words in text_of(r)
    assert session_cookie(r) is None
    assert [row[1] for row in log_rows(tmp_path)] == [event]
    # ... and the same set-up lets somebody in
    if case != "file unusable":
        assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302


async def test_unusable_file_never_sends_the_password(monkeypatch, tmp_path):
    ds, sierra = await started(monkeypatch, tmp_path, doc=None)
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 503
    assert sierra.calls == []
    write_doc(tmp_path / "staff-groups.json", make_doc())  # same set-up, file restored: the password goes out
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302
    assert len(sierra.calls) == 1


async def test_closed_notice_is_on_the_form_before_typing(monkeypatch, tmp_path):
    ds, _ = await started(monkeypatch, tmp_path)
    page = await ds.client.get("/-/sierra-auth/login")
    assert page.status_code == 200 and CLOSED not in text_of(page) and 'name="password"' in page.text
    (tmp_path / "staff-groups.json").unlink()
    page = await ds.client.get("/-/sierra-auth/login")
    assert page.status_code == 200 and CLOSED in text_of(page) and 'name="password"' in page.text


async def test_stale_file_still_signs_in_a_listed_person(monkeypatch, tmp_path):
    ds, _ = await started(monkeypatch, tmp_path)
    write_doc(tmp_path / "staff-groups.json", make_doc(), checked_at=datetime.now(timezone.utc) - timedelta(days=4))
    actor, _ = await sign_in(ds, "xadmin")
    assert actor["groups"] == ["staff"]
    r = await post_login(ds, "xghost", SIERRA_PW)
    assert r.status_code == 403 and REFUSED in text_of(r)


async def test_stale_file_signs_in_a_listed_person_without_staff_with_no_groups(monkeypatch, tmp_path):
    doc = make_doc()
    doc["principals"].append(
        {
            "account": "acct-9",
            "branch": "",
            "identities": [{"system": "sierra", "name": "xnostaff"}],
            "groups": [{"group": "patron-data", "via": "grant", "sign_in_window_days": 30}],
        }
    )
    ds, _ = await started(monkeypatch, tmp_path, doc=doc)
    write_doc(tmp_path / "staff-groups.json", doc, checked_at=datetime.now(timezone.utc) - timedelta(days=4))
    actor, _ = await sign_in(ds, "xnostaff")
    assert actor["groups"] == []
    r = await post_login(ds, "xghost", SIERRA_PW)
    assert r.status_code == 403 and REFUSED in text_of(r)


class FileGoesAwayDuringSierra(FakeSierra):
    def __init__(self, path):
        super().__init__()
        self.path = path

    async def async_request(self, method, url, json=None):
        self.path.unlink(missing_ok=True)
        return await super().async_request(method, url, json=json)


async def test_file_lost_while_sierra_answers_closes_sign_in(monkeypatch, tmp_path):
    ds, _ = await started(monkeypatch, tmp_path)
    path = tmp_path / "staff-groups.json"
    sierra = install_sierra(ds, FileGoesAwayDuringSierra(path))
    r = await post_login(ds, "xmember", SIERRA_PW)
    assert r.status_code == 503 and CLOSED in text_of(r) and REFUSED not in text_of(r)
    assert session_cookie(r) is None
    assert [row[1] for row in log_rows(tmp_path)] == ["login_closed"]
    assert len(sierra.calls) == 1
    # same set-up, file in place and left alone: signs in
    write_doc(path, make_doc())
    install_sierra(ds)
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302


async def test_other_case_accepted_by_sierra_is_refused_by_the_file(monkeypatch, tmp_path):
    ds, sierra = await started(monkeypatch, tmp_path)
    r = await post_login(ds, "Xmember", SIERRA_PW)
    assert r.status_code == 403 and REFUSED in text_of(r)
    assert sierra.calls[0][2]["username"] == "Xmember"
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302


async def test_spaces_round_the_name_are_trimmed(monkeypatch, tmp_path):
    ds, sierra = await started(monkeypatch, tmp_path)
    padded = " " + SIERRA_PW + " "
    sierra.password = padded
    r = await post_login(ds, "  xmember ", padded)
    assert r.status_code == 302
    assert sierra.calls == [("POST", "users/validate", {"username": "xmember", "password": padded})]
    # the same untrimmed password is not the trimmed one
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 401


async def test_five_refusals_by_the_file_lock_nobody_out(monkeypatch, tmp_path):
    ds, _ = await started(monkeypatch, tmp_path)
    for _ in range(6):
        assert (await post_login(ds, "xghost", SIERRA_PW)).status_code == 403
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302


async def test_wrong_passwords_still_lock_after_five(monkeypatch, tmp_path):
    ds, sierra = await started(monkeypatch, tmp_path)
    for _ in range(5):
        assert (await post_login(ds, "xmember", "wrong")).status_code == 401
    r = await post_login(ds, "xmember", "wrong")
    assert r.status_code == 429
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 429  # even the right one
    assert len(sierra.calls) == 5


async def test_there_is_no_local_password(monkeypatch, tmp_path):
    ds, sierra = await started(monkeypatch, tmp_path)
    r = await post_login(ds, "admin", "adminpw")
    assert r.status_code == 401
    assert sierra.calls == [("POST", "users/validate", {"username": "admin", "password": "adminpw"})]
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302


async def test_sierra_unreachable_is_503_and_not_counted(monkeypatch, tmp_path):
    ds, _ = await started(monkeypatch, tmp_path)
    install_sierra(ds, FakeSierra(error=RuntimeError("down")))
    for _ in range(6):
        assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 503
    install_sierra(ds)
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302
    assert "login_failure" in [r[1] for r in log_rows(tmp_path)]


async def test_empty_fields_count_as_failures(monkeypatch, tmp_path):
    ds, sierra = await started(monkeypatch, tmp_path)
    for _ in range(5):
        assert (await post_login(ds, "xmember", "")).status_code == 400
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 429
    assert sierra.calls == []


async def test_form_does_not_capitalise(monkeypatch, tmp_path):
    ds, _ = await started(monkeypatch, tmp_path)
    html = (await ds.client.get("/-/sierra-auth/login")).text
    tag = re.search(r"<input[^>]*id=\"username\"[^>]*>", html).group(0)
    for attr in ('autocapitalize="none"', 'autocorrect="off"', 'spellcheck="false"'):
        assert attr in tag


async def test_cross_site_post_is_refused(monkeypatch, tmp_path):
    ds, sierra = await started(monkeypatch, tmp_path)
    r = await post_login(ds, "xmember", SIERRA_PW, headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403
    assert sierra.calls == [] and session_cookie(r) is None
    assert (await post_login(ds, "xmember", SIERRA_PW, headers={"Sec-Fetch-Site": "same-origin"})).status_code == 302


async def test_plain_http_post_with_matching_origin_works(monkeypatch, tmp_path):
    ds, _ = await started(monkeypatch, tmp_path)
    host = "reports.example:8001"
    r = await post_login(ds, "xmember", SIERRA_PW, headers={"Origin": "http://" + host, "Host": host})
    assert r.status_code == 302
    mismatch = await post_login(ds, "xmember", SIERRA_PW, headers={"Origin": "http://evil.example", "Host": host})
    assert mismatch.status_code == 403


async def test_password_is_nowhere_in_the_log(monkeypatch, tmp_path):
    secret = "zq-secret-7731"
    ds, sierra = await started(monkeypatch, tmp_path)
    sierra.password = secret
    await post_login(ds, "xmember", "wrong-" + secret)       # failure
    await post_login(ds, "xghost", secret)                   # refused
    await post_login(ds, "xmember", secret)                  # success
    (tmp_path / "staff-groups.json").unlink()
    await post_login(ds, "xmember", secret)                  # closed
    install_sierra(ds, FakeSierra(error=RuntimeError("down " + secret)))
    write_doc(tmp_path / "staff-groups.json", make_doc())
    await post_login(ds, "xmember", secret)                  # unreachable
    rows = log_rows(tmp_path)
    assert {r[1] for r in rows} == {"login_failure", "login_refused", "login_success", "login_closed"}
    assert secret not in repr(rows)


async def test_sign_in_is_closed_while_root_mode_is_on(monkeypatch, tmp_path):
    """Nobody is signed in under `serve --root`, so the page says so and Sierra is not asked."""
    ds, sierra = await started(monkeypatch, tmp_path)
    page = await ds.client.get("/-/sierra-auth/login")
    assert page.status_code == 200 and CLOSED_ROOT not in page.text
    await sign_in(ds, "xmember")  # twin
    sierra.calls.clear()

    ds.root_enabled = True  # set after startup, as `serve --root` does
    page = await ds.client.get("/-/sierra-auth/login")
    assert page.status_code == 200 and CLOSED_ROOT in page.text
    # Right or wrong password: the same answer, and it never counts as a failed attempt.
    for password in [SIERRA_PW] + ["wrong"] * 6:
        r = await post_login(ds, "xmember", password)
        assert r.status_code == 503 and CLOSED_ROOT in r.text
        assert session_cookie(r) is None
    assert sierra.calls == []
    rows = log_rows(tmp_path)
    assert rows[0][1] == "login_success"
    assert rows[1:] == [("xmember", "login_closed", "root mode is on (--root)")] * 7
