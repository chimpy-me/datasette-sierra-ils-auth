"""What people are told: the refused page, and notices when the staff list is old or missing."""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from .groups_fixture import make_doc, write_doc
from .helpers import make_ds, own_cookie

pytestmark = pytest.mark.asyncio

REFUSED = "You are signed in as {}, but this page needs access your login does not have."
STALE = "The staff list is out of date, so only basic staff access is on for now."
UNUSABLE = "The staff list is missing or cannot be used, so only basic staff access is on for now."
PAGES = ["/", "/lake", "/lake/open_list", "/lake/open_list/1"]


def lake_db(tmp_path):
    path = tmp_path / "lake.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE patrons (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO patrons VALUES (1, 'made-up patron')")
    conn.execute("CREATE TABLE open_list (id INTEGER PRIMARY KEY, title TEXT)")
    conn.execute("INSERT INTO open_list VALUES (1, 'made-up title')")
    conn.commit()
    conn.close()
    return path


async def started(monkeypatch, tmp_path, doc=None):
    config = {"databases": {"lake": {"allow_sql": False, "tables": {"patrons": {"allow": {"groups": "patron-data"}}}}}}
    ds = make_ds(monkeypatch, tmp_path, doc=make_doc() if doc is None else doc,
                 files=[str(lake_db(tmp_path))], config=config)
    await ds.invoke_startup()
    return ds


async def get(ds, path, who):
    return await ds.client.get(path, cookies=own_cookie(ds, who) if who else None)


def make_stale(tmp_path):
    write_doc(tmp_path / "staff-groups.json", make_doc(), checked_at=datetime.now(timezone.utc) - timedelta(days=4))


async def test_refused_page_says_who_you_are(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    r = await get(ds, "/lake/patrons", "xstaff")
    assert r.status_code == 403
    assert r.headers["content-type"].startswith("text/html")
    assert REFUSED.format("xstaff") in r.text
    assert (await get(ds, "/lake/patrons", "xmember")).status_code == 200


async def test_refused_page_escapes_the_login(monkeypatch, tmp_path):
    odd = "xstaff<b>&"
    doc = make_doc()
    doc["principals"][2]["identities"] = [{"system": "sierra", "name": odd}]
    ds = await started(monkeypatch, tmp_path, doc=doc)
    r = await get(ds, "/lake/patrons", odd)
    assert r.status_code == 403
    assert REFUSED.format("xstaff&lt;b&gt;&amp;") in r.text
    assert odd not in r.text


async def test_refused_json_stays_json(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    r = await get(ds, "/lake/patrons.json", "xstaff")
    assert r.status_code == 403
    assert r.headers["content-type"].startswith("application/json")
    assert r.json()["ok"] is False
    r = await ds.client.get("/lake/patrons", headers={"Accept": "application/json"}, cookies=own_cookie(ds, "xstaff"))
    assert r.status_code == 403 and r.json()["ok"] is False
    assert (await get(ds, "/lake/patrons.json", "xmember")).status_code == 200


@pytest.mark.parametrize("suffix", [".csv", ".tsv"])
async def test_refused_csv_stays_plain_text(monkeypatch, tmp_path, suffix):
    ds = await started(monkeypatch, tmp_path)
    r = await get(ds, "/lake/patrons" + suffix, "xstaff")
    assert r.status_code == 403
    assert r.headers["content-type"].startswith("text/plain")
    assert "signed in as" not in r.text
    assert (await get(ds, "/lake/patrons.csv", "xmember")).status_code == 200


async def test_signed_out_refusal_is_datasette_s_own(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    r = await get(ds, "/lake/patrons", None)
    assert r.status_code == 403
    assert r.headers["content-type"].startswith("text/html")
    assert "signed in as" not in r.text
    assert REFUSED.format("xstaff") in (await get(ds, "/lake/patrons", "xstaff")).text


async def test_stale_notice(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    make_stale(tmp_path)
    for page in PAGES:
        r = await get(ds, page, "xstaff")
        assert r.status_code == 200, page
        assert STALE in r.text, page
        assert UNUSABLE not in r.text, page


async def test_unusable_notice(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    (tmp_path / "staff-groups.json").unlink()
    for page in PAGES:
        r = await get(ds, page, "xstaff")
        assert r.status_code == 200, page
        assert UNUSABLE in r.text, page
        assert STALE not in r.text, page


async def test_no_notice_when_good_or_signed_out(monkeypatch, tmp_path):
    ds = await started(monkeypatch, tmp_path)
    for page in PAGES:
        for who in ("xstaff", None):
            text = (await get(ds, page, who)).text
            assert STALE not in text and UNUSABLE not in text, (page, who)
    make_stale(tmp_path)
    for page in PAGES:
        assert STALE not in (await get(ds, page, None)).text, page
        assert STALE in (await get(ds, page, "xstaff")).text, page  # beside: signed in, it shows
    (tmp_path / "staff-groups.json").unlink()
    for page in PAGES:
        assert UNUSABLE not in (await get(ds, page, None)).text, page
