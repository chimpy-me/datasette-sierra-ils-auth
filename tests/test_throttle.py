"""Failed sign-in cap and sierra_status logging."""

import sqlite3

import pytest

from datasette_sierra_ils_auth.throttle import Throttle

from .helpers import SIERRA_PW, FakeSierra, install_sierra, make_ds, post_login

pytestmark = pytest.mark.asyncio


async def setup(monkeypatch, tmp_path, stub=None, plugin_config=None):
    ds = make_ds(monkeypatch, tmp_path, **(plugin_config or {}))
    await ds.invoke_startup()
    return ds, install_sierra(ds, stub)


def log_rows(tmp_path):
    conn = sqlite3.connect(tmp_path / "auth.db")
    try:
        return conn.execute("SELECT sierra_login, event, details FROM auth_log ORDER BY id").fetchall()
    finally:
        conn.close()


async def test_sixth_failure_is_refused_without_calling_sierra(monkeypatch, tmp_path):
    ds, stub = await setup(monkeypatch, tmp_path)
    for _ in range(5):
        assert (await post_login(ds, "zzz-probe", "bad")).status_code == 401
    r = await post_login(ds, "zzz-probe", "bad")
    assert r.status_code == 429
    assert "Too many failed sign-in attempts; try again in 15 minutes" in r.text
    assert len(stub.calls) == 5
    throttled = [row for row in log_rows(tmp_path) if row[1] == "login_throttled"]
    assert len(throttled) == 1 and throttled[0][0] == "zzz-probe"
    assert "bad" not in (throttled[0][2] or "").replace("address", "")


async def test_throttled_attempt_is_refused_even_with_the_right_password(monkeypatch, tmp_path):
    ds, stub = await setup(monkeypatch, tmp_path)
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302  # control: right password signs in
    for _ in range(5):
        await post_login(ds, "xmember", "wrong")
    r = await post_login(ds, "xmember", SIERRA_PW)
    assert r.status_code == 429
    assert len(stub.calls) == 6


async def test_cap_is_per_address_too(monkeypatch, tmp_path):
    ds, stub = await setup(monkeypatch, tmp_path)
    for n in range(5):
        assert (await post_login(ds, f"user{n}", "bad")).status_code == 401
    r = await post_login(ds, "user-new", "bad")
    assert r.status_code == 429 and len(stub.calls) == 5


async def test_forged_forwarded_for_does_not_reset_the_cap(monkeypatch, tmp_path):
    ds, _ = await setup(monkeypatch, tmp_path, plugin_config={"trust_forwarded": True})
    for n in range(5):
        r = await post_login(ds, f"user{n}", "bad", headers={"X-Forwarded-For": f"10.0.0.{n}, 100.64.0.9"})
        assert r.status_code == 401
    r = await post_login(ds, "user-new", "bad", headers={"X-Forwarded-For": "10.0.0.99, 100.64.0.9"})
    assert r.status_code == 429


async def test_forwarded_for_is_ignored_unless_trusted(monkeypatch, tmp_path):
    ds, _ = await setup(monkeypatch, tmp_path)  # trust_forwarded off
    for n in range(5):
        await post_login(ds, f"user{n}", "bad", headers={"X-Forwarded-For": f"10.0.0.{n}"})
    r = await post_login(ds, "user-new", "bad", headers={"X-Forwarded-For": "10.0.0.77"})
    assert r.status_code == 429


async def test_username_cap_holds_across_addresses_through_the_view(monkeypatch, tmp_path):
    ds, stub = await setup(monkeypatch, tmp_path, plugin_config={"trust_forwarded": True})
    for n in range(5):
        r = await post_login(ds, "Foo", "bad", headers={"X-Forwarded-For": f"10.0.0.{n}"})
        assert r.status_code == 401
    # a sixth attempt, new address, differently cased and padded name
    r = await post_login(ds, "  fOO ", "bad", headers={"X-Forwarded-For": "10.0.0.9"})
    assert r.status_code == 429 and len(stub.calls) == 5


async def test_other_username_from_a_used_address_is_not_blocked(monkeypatch, tmp_path):
    ds, stub = await setup(monkeypatch, tmp_path, plugin_config={"trust_forwarded": True})
    for n in range(5):
        await post_login(ds, "Foo", "bad", headers={"X-Forwarded-For": f"10.0.0.{n}"})
    r = await post_login(ds, "Bar", "bad", headers={"X-Forwarded-For": "10.0.0.1"})
    assert r.status_code == 401 and len(stub.calls) == 6


async def test_trusted_distinct_last_hops_are_distinct_addresses(monkeypatch, tmp_path):
    ds, _ = await setup(monkeypatch, tmp_path, plugin_config={"trust_forwarded": True})
    for n in range(5):
        await post_login(ds, f"user{n}", "bad", headers={"X-Forwarded-For": "1.1.1.1"})
    r = await post_login(ds, "other", "bad", headers={"X-Forwarded-For": "2.2.2.2"})
    assert r.status_code == 401


async def test_non_204_status_is_logged(monkeypatch, tmp_path):
    ds, _ = await setup(monkeypatch, tmp_path)
    await post_login(ds, "zzz-probe", "hunter2-secret")
    details = [r[2] for r in log_rows(tmp_path) if r[1] == "login_failure"]
    assert any("sierra_status=400" in d and "code=108" in d for d in details)
    assert not any("hunter2-secret" in (d or "") for _, _, d in log_rows(tmp_path))


async def test_non_204_without_json_body_logs_status_only(monkeypatch, tmp_path):
    ds, _ = await setup(monkeypatch, tmp_path, FakeSierra(status=500))
    r = await post_login(ds, "zzz-probe", "bad")
    assert r.status_code == 401
    details = [r[2] for r in log_rows(tmp_path) if r[1] == "login_failure"]
    assert any("sierra_status=500" in d and "code=" not in d for d in details)


async def test_window_expires(monkeypatch, tmp_path):
    ds, _ = await setup(monkeypatch, tmp_path)
    now = [1000.0]
    ds._sierra_throttle = Throttle(clock=lambda: now[0])
    for _ in range(5):
        await post_login(ds, "zzz-probe", "bad")
    assert (await post_login(ds, "zzz-probe", "bad")).status_code == 429
    now[0] += 899
    assert (await post_login(ds, "zzz-probe", "bad")).status_code == 429
    now[0] += 2
    assert (await post_login(ds, "zzz-probe", "bad")).status_code == 401


async def test_case_folded_username(monkeypatch, tmp_path):
    t = Throttle(limit=2)
    t.record_failure("ZZZ-Probe", "a1")
    t.record_failure("zzz-probe", "a2")
    assert t.blocked("Zzz-PROBE", "a3")
    assert not t.blocked("someone-else", "a3")


async def test_success_does_not_count(monkeypatch, tmp_path):
    ds, stub = await setup(monkeypatch, tmp_path)
    for _ in range(10):
        assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302
    assert len(stub.calls) == 10


async def test_success_does_not_reset_the_cap(monkeypatch, tmp_path):
    ds, _ = await setup(monkeypatch, tmp_path)
    for _ in range(4):
        await post_login(ds, "xmember", "bad")
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302
    assert (await post_login(ds, "xmember", "bad")).status_code == 401  # 5th
    assert (await post_login(ds, "xmember", "bad")).status_code == 429


async def test_missing_credentials_and_sierra_refusals_count(monkeypatch, tmp_path):
    ds, _ = await setup(monkeypatch, tmp_path)
    for _ in range(3):
        assert (await post_login(ds, "xmember", "")).status_code == 400
    for _ in range(2):
        await post_login(ds, "xmember", "bad")
    assert (await post_login(ds, "xmember", "bad")).status_code == 429


async def test_a_refusal_by_the_file_does_not_count(monkeypatch, tmp_path):
    ds, _ = await setup(monkeypatch, tmp_path)
    for _ in range(5):
        assert (await post_login(ds, "xghost", SIERRA_PW)).status_code == 403
    assert (await post_login(ds, "xghost", SIERRA_PW)).status_code == 403  # never 429
    assert (await post_login(ds, "xmember", SIERRA_PW)).status_code == 302
