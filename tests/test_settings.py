"""Plugin settings and the startup guards."""

import asyncio

import pytest
from datasette.utils import StartupError

from datasette_sierra_ils_auth import settings

from .helpers import make_ds

GATED = {"patrons": {"allow": {"groups": "patron-data"}}}


def start(ds):
    asyncio.run(ds.invoke_startup())


def refused(ds) -> str:
    with pytest.raises(StartupError) as e:
        start(ds)
    return str(e.value)


def test_a_good_configuration_starts(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    start(ds)
    s = settings.load(ds)
    assert s.groups_path == tmp_path / "staff-groups.json"
    assert (s.environment, s.system, s.superusers_path, s.trust_forwarded) == ("dev", "sierra", None, False)


def test_missing_groups_path_or_environment_stops_startup(monkeypatch, tmp_path):
    for name in ("groups_path", "environment"):
        message = refused(make_ds(monkeypatch, tmp_path, **{name: None}))
        assert name in message


def test_environment_must_be_prod_or_dev(monkeypatch, tmp_path):
    message = refused(make_ds(monkeypatch, tmp_path, environment="test"))
    assert "environment" in message and "prod" in message and "dev" in message
    assert "test" not in message  # the value may come from the process environment; never printed


def test_the_retired_local_password_stops_startup(monkeypatch, tmp_path):
    secret = "zq-local-secret-4417"
    ds = make_ds(monkeypatch, tmp_path)
    monkeypatch.setenv("SIERRA_AUTH_ADMIN_PASSWORD", secret)
    message = refused(ds)
    assert "SIERRA_AUTH_ADMIN_PASSWORD" in message and "retired" in message
    assert secret not in message
    monkeypatch.delenv("SIERRA_AUTH_ADMIN_PASSWORD")  # the same set-up without it starts
    start(make_ds(monkeypatch, tmp_path))


@pytest.mark.parametrize("gone", ["default_role", "seed_roles"])
def test_a_retired_setting_stops_startup(monkeypatch, tmp_path, gone):
    message = refused(make_ds(monkeypatch, tmp_path, **{gone: "viewer"}))
    assert gone in message and "retired" in message


def test_signed_tokens_left_on_stops_startup(monkeypatch, tmp_path):
    message = refused(make_ds(monkeypatch, tmp_path, settings={"allow_signed_tokens": True}))
    assert "allow_signed_tokens" in message


@pytest.mark.parametrize("allow_sql", ["absent", True, {"groups": "staff"}])
def test_sql_left_on_beside_a_gated_table_stops_startup(monkeypatch, tmp_path, allow_sql):
    db = {"tables": GATED}
    if allow_sql != "absent":
        db["allow_sql"] = allow_sql
    message = refused(make_ds(monkeypatch, tmp_path, config={"databases": {"lake": db}}))
    assert "lake" in message and "allow_sql" in message


@pytest.mark.parametrize("how", ["database", "top", "setting"])
def test_sql_off_beside_a_gated_table_starts(monkeypatch, tmp_path, how):
    db = {"tables": GATED}
    config, extra = {"databases": {"lake": db}}, {}
    if how == "database":
        db["allow_sql"] = False
    elif how == "top":
        config["allow_sql"] = False
    else:
        extra = {"default_allow_sql": False}
    start(make_ds(monkeypatch, tmp_path, config=config, settings=extra))


# Observed on Datasette 1.0a48: a database's own allow_sql (true, or an allow block)
# answers a signed-out reader's query even with allow_sql false at the top level or
# default_allow_sql off. So only false on the database, or nothing there, will do.
@pytest.mark.parametrize(
    "db_sql, top, setting",
    [(True, False, None), (True, None, False), ({"unauthenticated": True}, None, False), ({"id": "*"}, False, None)],
)
def test_a_database_s_own_allow_sql_beats_top_level_and_setting(monkeypatch, tmp_path, db_sql, top, setting):
    config = {"databases": {"lake": {"tables": GATED, "allow_sql": db_sql}}}
    if top is not None:
        config["allow_sql"] = top
    extra = {} if setting is None else {"default_allow_sql": setting}
    message = refused(make_ds(monkeypatch, tmp_path, config=config, settings=extra))
    assert "lake" in message and "allow_sql" in message


def test_sql_left_on_with_no_gated_table_starts(monkeypatch, tmp_path):
    start(make_ds(monkeypatch, tmp_path, config={"databases": {"lake": {"tables": {"open_list": {}}}}}))


def test_a_missing_file_does_not_stop_startup(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path, doc=None)
    start(ds)
    assert not (tmp_path / "staff-groups.json").exists()


def test_cross_database_queries_beside_a_gated_table_stop_startup(monkeypatch, tmp_path):
    config = {"allow_sql": False, "databases": {"lake": {"allow_sql": False, "tables": GATED}}}
    message = refused(make_ds(monkeypatch, tmp_path, config=config, crossdb=True))
    assert "crossdb" in message


def test_cross_database_queries_with_no_gated_table_start(monkeypatch, tmp_path):
    config = {"databases": {"lake": {"tables": {"open_list": {}}}}}
    start(make_ds(monkeypatch, tmp_path, config=config, crossdb=True))


# Every other way Datasette 1.0a48 gates a table (default_permissions/config.py).
VIEW_TABLE = {"view-table": {"groups": "patron-data"}}
SQL_GATED_SHAPES = {
    "table permissions": lambda: ({}, {"tables": {"patrons": {"permissions": VIEW_TABLE}}}),
    "database permissions": lambda: ({}, {"permissions": VIEW_TABLE}),
    "root permissions": lambda: ({"permissions": VIEW_TABLE}, {}),
}


@pytest.mark.parametrize("shape", list(SQL_GATED_SHAPES))
@pytest.mark.parametrize("sql_off", [False, True])
def test_sql_guard_sees_every_way_to_gate_a_table(monkeypatch, tmp_path, shape, sql_off):
    root, db = SQL_GATED_SHAPES[shape]()
    if sql_off:
        db["allow_sql"] = False
    ds = make_ds(monkeypatch, tmp_path, config={**root, "databases": {"lake": db}})
    if sql_off:
        start(ds)  # the control: same gate, SQL off on the database
    else:
        message = refused(ds)
        assert "lake" in message and "allow_sql" in message


CROSSDB_GATED_SHAPES = {
    "database allow": lambda: ({}, {"allow": {"groups": "patron-data"}}),
    "root allow": lambda: ({"allow": {"groups": "staff"}}, {}),
    "table permissions": lambda: ({}, {"tables": {"patrons": {"permissions": VIEW_TABLE}}}),
    "database permissions": lambda: ({}, {"permissions": {"execute-sql": {"groups": "patron-data"}}}),
    "root permissions": lambda: ({"permissions": {"view-database": {"groups": "staff"}}}, {}),
}


@pytest.mark.parametrize("shape", list(CROSSDB_GATED_SHAPES))
@pytest.mark.parametrize("crossdb", [True, False])
def test_crossdb_guard_sees_every_way_to_gate(monkeypatch, tmp_path, shape, crossdb):
    root, db = CROSSDB_GATED_SHAPES[shape]()
    db["allow_sql"] = False
    ds = make_ds(monkeypatch, tmp_path, config={**root, "databases": {"lake": db}}, crossdb=crossdb)
    if crossdb:
        assert "crossdb" in refused(ds)
    else:
        start(ds)  # the control: same gate, cross-database queries off
