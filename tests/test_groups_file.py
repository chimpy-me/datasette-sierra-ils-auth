"""The staff-groups file reader."""

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from datasette_sierra_ils_auth import groups_file
from datasette_sierra_ils_auth.groups_file import FileState, GroupsFile, check

from .groups_fixture import CONTRACT_DIR, make_doc, write_doc

NOW = datetime(2026, 12, 12, 18, 0, 0, tzinfo=timezone.utc)
LOGINS = ("xmember", "xstaff", "xadmin", "xsuper", "xlapsed", "xghost")


def reader(path, now=NOW, environment="dev"):
    return GroupsFile(path, environment, now=lambda: now)


@pytest.fixture
def path(tmp_path):
    return tmp_path / "staff-groups.json"


@pytest.fixture
def good(path):
    write_doc(path, make_doc(), checked_at=NOW)
    return path


def tamper(path, fn):
    """Rewrite the file after the fact, so a hash that write_doc made is left wrong."""
    doc = json.loads(path.read_text())
    fn(doc)
    path.write_text(json.dumps(doc))


def test_schema_copy_matches_the_released_hash():
    digest = hashlib.sha256((CONTRACT_DIR / "staff-groups-1.0.0.schema.json").read_bytes()).hexdigest()
    assert digest == "43aa796f07104cea34896a62d5d11986a5a205c68f892f0fe1e37f5029791e7c"


def test_examples_copy_matches_the_lake_s_hash():
    digest = hashlib.sha256((CONTRACT_DIR / "staff-groups-1.0.0.examples.json").read_bytes()).hexdigest()
    assert digest == "108933d43bd58ca3fed1bd68006cdae70538c1ddb6b52bc11b0e97c5d725c3dd"


def test_every_lake_example_gets_the_lake_s_verdict():
    entries = json.loads((CONTRACT_DIR / "staff-groups-1.0.0.examples.json").read_bytes())
    assert {e["expect"] for e in entries} == {"valid", "invalid"}
    for e in entries:
        assert (check(e["doc"]) == []) == (e["expect"] == "valid"), e["name"]


def test_fixture_documents_pass_the_checker(good):
    assert check(json.loads(good.read_text())) == []


def test_member_has_their_groups(good):
    view = reader(good).view()
    assert view.state is FileState.GOOD
    assert view.groups_for("sierra", "xmember") == ["patron-data", "staff"]
    assert view.groups_for("sierra", "xadmin") == ["admin", "staff"]


def test_not_in_file_is_none(good):
    assert reader(good).view().groups_for("sierra", "xghost") is None


def test_other_case_is_none(good):
    view = reader(good).view()
    assert view.groups_for("sierra", "xmember") is not None
    assert view.groups_for("sierra", "XMEMBER") is None
    assert view.groups_for("sierra", "Xmember") is None


def test_other_system_is_none(good):
    view = reader(good).view()
    assert view.groups_for("sierra", "xmember") is not None
    assert view.groups_for("koha", "xmember") is None


def test_grant_good_through_its_last_utc_day(path):
    today = NOW.date()
    doc = make_doc()
    doc["principals"][0]["groups"][1]["ends_on"] = today.isoformat()
    doc["principals"][1]["groups"][1]["ends_on"] = (today - timedelta(days=1)).isoformat()
    write_doc(path, doc, checked_at=NOW)
    view = reader(path, now=NOW.replace(hour=23, minute=59, second=59)).view()
    assert view.groups_for("sierra", "xmember") == ["patron-data", "staff"]
    assert view.groups_for("sierra", "xadmin") == ["staff"]
    # the same file a second after midnight UTC: the last day has passed
    after = reader(path, now=NOW.replace(hour=0) + timedelta(days=1)).view()
    assert after.groups_for("sierra", "xmember") == ["staff"]


def test_unknown_fields_are_ignored(path):
    doc = make_doc(extra={"a": 1})
    doc["groups"]["staff"]["note"] = "x"
    doc["principals"][0]["future"] = [1]
    doc["principals"][0]["identities"][0]["future"] = "y"
    doc["principals"][0]["groups"][0]["future"] = None
    write_doc(path, doc, checked_at=NOW)
    view = reader(path).view()
    assert view.state is FileState.GOOD
    assert view.groups_for("sierra", "xmember") == ["patron-data", "staff"]


def _missing(p):
    pass


def _empty(p):
    p.write_bytes(b"")


def _not_json(p):
    p.write_text("staff-groups, soon")


def _list(p):
    p.write_text("[1, 2]")


def _not_utf8(p):
    p.write_bytes(b"\xff\xfe{\"a\": 1}")


def _directory(p):
    p.mkdir()


def _deeply_nested(p):
    p.write_text("[" * 100_000)  # json.loads raises RecursionError, not ValueError


def _prod(p):
    write_doc(p, make_doc(environment="prod"), checked_at=NOW)


def _bad_contract_hash(p):
    write_doc(p, make_doc(), checked_at=NOW)
    tamper(p, lambda d: d.update(contract_sha256="1" * 64))


def _bad_content_hash(p):
    write_doc(p, make_doc(), checked_at=NOW)
    tamper(p, lambda d: d.update(content_sha256="0" * 64))


def _undeclared_group(p):
    doc = make_doc()
    doc["principals"][0]["groups"].append({"group": "ghost", "via": "rule", "sign_in_window_days": 5})
    write_doc(p, doc, checked_at=NOW)


def _duplicate_identity(p):
    doc = make_doc()
    doc["principals"][1]["identities"].append({"system": "sierra", "name": "xmember"})
    write_doc(p, doc, checked_at=NOW)


BREAKS = [
    _missing, _empty, _not_json, _list, _not_utf8, _directory, _deeply_nested, _prod,
    _bad_contract_hash, _bad_content_hash, _undeclared_group, _duplicate_identity,
]


@pytest.mark.parametrize("break_it", BREAKS, ids=lambda f: f.__name__)
def test_unusable(path, break_it):
    break_it(path)
    view = reader(path).view()
    assert view.state is FileState.UNUSABLE
    assert view.groups_for("sierra", "xmember") is None


@pytest.mark.parametrize("break_it", BREAKS, ids=lambda f: f.__name__)
def test_reason_never_names_a_login(path, break_it):
    break_it(path)
    reason = reader(path).view().reason
    assert reason
    assert not any(login in reason for login in LOGINS)


def test_a_check_that_runs_out_of_stack_is_unusable(good, monkeypatch):
    """A RecursionError while checking (not only while decoding) makes the file unusable, not a crash."""
    assert reader(good).view().state is FileState.GOOD  # twin: the same file, checked normally

    def too_deep(doc):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(groups_file, "check", too_deep)
    view = reader(good).view()
    assert view.state is FileState.UNUSABLE and view.groups_for("sierra", "xmember") is None


def test_unusable_has_a_good_twin(good):
    # the cases above are not unusable merely because of the set-up
    assert reader(good).view().state is FileState.GOOD


def test_three_days_old_is_good_and_a_second_more_is_stale(path):
    write_doc(path, make_doc(), checked_at=NOW - timedelta(days=3))
    assert reader(path).view().state is FileState.GOOD
    write_doc(path, make_doc(), checked_at=NOW - timedelta(days=3, seconds=1))
    assert reader(path).view().state is FileState.STALE


def test_stale_gives_staff_only_to_people_listed(path):
    doc = make_doc()
    write_doc(path, doc, checked_at=NOW - timedelta(days=4))
    view = reader(path).view()
    assert view.state is FileState.STALE
    assert view.groups_for("sierra", "xadmin") == ["staff"]
    assert view.groups_for("sierra", "xmember") == ["staff"]
    assert view.groups_for("sierra", "xghost") is None


def test_stale_gives_nothing_to_a_listed_person_without_staff(path):
    doc = make_doc()
    doc["principals"][1]["groups"] = [{"group": "admin", "via": "grant", "sign_in_window_days": 7}]
    write_doc(path, doc, checked_at=NOW - timedelta(days=4))
    assert reader(path).view().groups_for("sierra", "xadmin") == []


def test_checked_at_over_an_hour_ahead_is_stale(path):
    write_doc(path, make_doc(), checked_at=NOW + timedelta(minutes=59))
    assert reader(path).view().state is FileState.GOOD
    write_doc(path, make_doc(), checked_at=NOW + timedelta(minutes=61))
    assert reader(path).view().state is FileState.STALE


def test_age_follows_the_clock_without_a_new_read(good):
    clock = [NOW]
    r = GroupsFile(good, "dev", now=lambda: clock[0])
    assert r.view().state is FileState.GOOD
    clock[0] = NOW + timedelta(days=3, seconds=1)
    assert r.view().state is FileState.STALE


def test_replaced_file_is_seen_without_a_restart(path, tmp_path):
    write_doc(path, make_doc(), checked_at=NOW)
    r = reader(path)
    assert r.view().groups_for("sierra", "xmember") == ["patron-data", "staff"]
    doc = make_doc()
    doc["principals"][0]["groups"] = [doc["principals"][0]["groups"][0]]
    other = write_doc(tmp_path / "next.json", doc, checked_at=NOW)
    os.replace(other, path)
    assert r.view().groups_for("sierra", "xmember") == ["staff"]


def test_file_becoming_unusable_is_seen(path, tmp_path):
    write_doc(path, make_doc(), checked_at=NOW)
    r = reader(path)
    assert r.view().state is FileState.GOOD
    junk = tmp_path / "junk.json"
    junk.write_text("not json at all")
    os.replace(junk, path)
    view = r.view()
    assert view.state is FileState.UNUSABLE
    assert view.groups_for("sierra", "xmember") is None


def test_file_removed_is_seen(good):
    r = reader(good)
    assert r.view().state is FileState.GOOD
    good.unlink()
    assert r.view().state is FileState.UNUSABLE


def test_unchanged_file_is_parsed_once(good):
    r = reader(good)
    check({})  # load the schema now, so the count below is only parses of the file
    real = json.loads
    with patch.object(groups_file.json, "loads", side_effect=real) as spy:
        r.view()
        r.view()
    assert spy.call_count == 1
