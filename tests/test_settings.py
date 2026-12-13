"""Plugin settings and the startup guards.

Every refusal sits beside a twin in the same set-up that starts.
"""

import asyncio
import os

import pytest
from datasette.utils import StartupError

import datasette_sierra_ils_auth
from datasette_sierra_ils_auth import settings

from .helpers import make_ds, make_lake, own_cookie

GATED = {"patrons": {"allow": {"groups": "patron-data"}}}


def start(ds):
    asyncio.run(ds.invoke_startup())


def refused(ds) -> str:
    with pytest.raises(StartupError) as e:
        start(ds)
    return str(e.value)


def lake_ds(monkeypatch, tmp_path, config=None, *, view=False, mutable=False, **kw):
    """make_ds with the made-up database `lake` attached (immutable unless `mutable`)."""
    path = tmp_path / "lake.db"
    if not path.exists():
        make_lake(path, view=view)
    attach = {"files": [str(path)]} if mutable else {"immutables": [str(path)]}
    return make_ds(monkeypatch, tmp_path, config=config, **attach, **kw)


def gated(**db_extra):
    return {"databases": {"lake": {"allow_sql": False, "tables": dict(GATED), **db_extra}}}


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
    message = refused(lake_ds(monkeypatch, tmp_path, {"databases": {"lake": db}}))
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
    start(lake_ds(monkeypatch, tmp_path, config, settings=extra))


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
    message = refused(lake_ds(monkeypatch, tmp_path, config, settings=extra))
    assert "lake" in message and "allow_sql" in message


def test_sql_left_on_with_no_gated_table_starts(monkeypatch, tmp_path):
    start(lake_ds(monkeypatch, tmp_path, {"databases": {"lake": {"tables": {"open_list": {}}}}}))


def test_a_missing_file_does_not_stop_startup(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path, doc=None)
    start(ds)
    assert not (tmp_path / "staff-groups.json").exists()


def test_cross_database_queries_beside_a_gated_table_stop_startup(monkeypatch, tmp_path):
    config = {"allow_sql": False, "databases": {"lake": {"allow_sql": False, "tables": GATED}}}
    message = refused(lake_ds(monkeypatch, tmp_path, config, crossdb=True))
    assert "crossdb" in message


def test_cross_database_queries_with_no_gated_table_start(monkeypatch, tmp_path):
    config = {"databases": {"lake": {"tables": {"open_list": {}}}}}
    start(lake_ds(monkeypatch, tmp_path, config, crossdb=True))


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
    ds = lake_ds(monkeypatch, tmp_path, {**root, "databases": {"lake": db}})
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
    ds = lake_ds(monkeypatch, tmp_path, {**root, "databases": {"lake": db}}, crossdb=crossdb)
    if crossdb:
        assert "crossdb" in refused(ds)
    else:
        start(ds)  # the control: same gate, cross-database queries off


# A3: a gate at the top of the configuration gates every attached database, named or not;
# and a permissions entry for execute-sql turns SQL on past the top level and the setting.

ROOT_GATES = {
    "root permissions view-table": {"permissions": VIEW_TABLE},
    "root allow": {"allow": {"groups": "staff"}},
}


@pytest.mark.parametrize("gate", list(ROOT_GATES))
@pytest.mark.parametrize("databases", ["absent", "names another"])
def test_a_root_gate_makes_an_unnamed_database_gated(monkeypatch, tmp_path, gate, databases):
    config = dict(ROOT_GATES[gate])
    if databases == "names another":
        make_lake(tmp_path / "other.db")
        config["databases"] = {"other": {"allow_sql": False}}
        extra_files = {"files": [str(tmp_path / "other.db")]}
    else:
        extra_files = {}
    message = refused(lake_ds(monkeypatch, tmp_path, config, **extra_files))
    assert "'lake'" in message and "allow_sql" in message
    # Twin: the same set-up with SQL off at the top starts.
    start(lake_ds(monkeypatch, tmp_path, {**config, "allow_sql": False}, **extra_files))


def test_a_root_gate_with_sql_on_leaks_by_query_without_the_guard(monkeypatch, tmp_path):
    """What the guard prevents, shown with the guard skipped: a signed-out reader reads the row by SQL."""
    ds = lake_ds(monkeypatch, tmp_path, {"permissions": VIEW_TABLE})
    monkeypatch.setattr(settings, "check_sql_is_off_beside_gated_tables", lambda ds: None)
    start(ds)
    q = asyncio.run(ds.client.get("/lake/-/query.json?sql=select+*+from+patrons"))
    assert q.status_code == 200 and "made-up patron" in q.text
    assert asyncio.run(ds.client.get("/lake/patrons.json")).status_code == 403  # the table itself is gated


@pytest.mark.parametrize(
    "top, setting",
    [(None, False), (False, None)],
    ids=["setting off", "top allow_sql false"],
)
@pytest.mark.parametrize("grant", [True, {"groups": "staff"}, 1], ids=["true", "groups", "one"])
def test_a_database_permissions_execute_sql_entry_stops_startup(monkeypatch, tmp_path, top, setting, grant):
    db = {"tables": GATED, "permissions": {"execute-sql": grant}}
    config = {"databases": {"lake": db}}
    if top is not None:
        config["allow_sql"] = top
    extra = {} if setting is None else {"default_allow_sql": setting}
    message = refused(lake_ds(monkeypatch, tmp_path, config, settings=extra))
    assert "'lake'" in message and "execute-sql" in message
    # Twins: the entry set to false, or gone, starts.
    db["permissions"] = {"execute-sql": False}
    start(lake_ds(monkeypatch, tmp_path, config, settings=extra))
    del db["permissions"]
    start(lake_ds(monkeypatch, tmp_path, config, settings=extra))


@pytest.mark.parametrize("db_sql", ["absent", False])
def test_a_table_permissions_execute_sql_entry_stops_startup(monkeypatch, tmp_path, db_sql):
    tables = {"patrons": {"allow": {"groups": "patron-data"}, "permissions": {"execute-sql": True}}}
    db = {"tables": tables}
    if db_sql is not False:
        config = {"databases": {"lake": db}, "allow_sql": False}
    else:
        config = {"databases": {"lake": {**db, "allow_sql": False}}}
    message = refused(lake_ds(monkeypatch, tmp_path, config))
    assert "'lake'" in message and "execute-sql" in message
    tables["patrons"]["permissions"] = {"execute-sql": False}  # twin
    start(lake_ds(monkeypatch, tmp_path, config))


# Checked on Datasette 1.0a48 (403 for everyone), so these start.
SAFE_SQL_SHAPES = {
    "root execute-sql beside root allow_sql false": ({"allow_sql": False, "permissions": {"execute-sql": True}}, {}, {}),
    "root execute-sql beside the setting off": ({"permissions": {"execute-sql": True}}, {}, {"default_allow_sql": False}),
    "database allow_sql false beside its own execute-sql": (
        {}, {"allow_sql": False, "permissions": {"execute-sql": True}}, {}),
}


@pytest.mark.parametrize("shape", list(SAFE_SQL_SHAPES))
def test_safe_sql_shapes_start_and_refuse_sql(monkeypatch, tmp_path, shape):
    root, db, extra = SAFE_SQL_SHAPES[shape]
    ds = lake_ds(monkeypatch, tmp_path, {**root, "databases": {"lake": {"tables": GATED, **db}}}, settings=extra)
    start(ds)
    for who in (None, "xstaff", "xmember"):
        cookies = own_cookie(ds, who) if who else None
        q = asyncio.run(ds.client.get("/lake/-/query.json?sql=select+*+from+patrons", cookies=cookies))
        assert q.status_code == 403, who
    member = asyncio.run(ds.client.get("/lake/patrons.json", cookies=own_cookie(ds, "xmember")))
    assert member.status_code == 200  # the let-in twin: the gate still opens for its group


# A1: a gated product must not hand out its database files.


def test_downloads_left_on_beside_a_gate_stop_startup(monkeypatch, tmp_path):
    message = refused(lake_ds(monkeypatch, tmp_path, gated(), settings={"default_allow_download": True}))
    assert "default_allow_download" in message
    ds = lake_ds(monkeypatch, tmp_path, gated())  # twin: the setting off
    start(ds)
    assert asyncio.run(ds.client.get("/lake.db")).status_code == 403


def test_downloads_on_with_nothing_gated_start_and_download(monkeypatch, tmp_path):
    ds = lake_ds(monkeypatch, tmp_path, {"databases": {"lake": {"tables": {"open_list": {}}}}},
                 settings={"default_allow_download": True})
    start(ds)
    assert asyncio.run(ds.client.get("/lake.db")).status_code == 200  # the immutable file is downloadable


@pytest.mark.parametrize("where", ["root", "database", "table"])
def test_a_permissions_entry_for_downloads_beside_a_gate_stops_startup(monkeypatch, tmp_path, where):
    config = gated()
    entry = {"view-database-download": True}
    if where == "root":
        config["permissions"] = entry
    elif where == "database":
        config["databases"]["lake"]["permissions"] = entry
    else:
        config["databases"]["lake"]["tables"]["open_list"] = {"permissions": entry}
    message = refused(lake_ds(monkeypatch, tmp_path, config))
    assert "view-database-download" in message
    start(lake_ds(monkeypatch, tmp_path, gated()))  # twin: no such entry


# A4: a view is its own resource; a gated database's views each need a decision.


def test_a_view_over_a_gated_table_stops_startup(monkeypatch, tmp_path):
    message = refused(lake_ds(monkeypatch, tmp_path, gated(), view=True))
    assert "v_patrons" in message and "'lake'" in message
    config = gated()
    config["databases"]["lake"]["tables"]["v_patrons"] = {"allow": {"groups": "patron-data"}}
    ds = lake_ds(monkeypatch, tmp_path, config, view=True)  # twin: the view has its own gate
    start(ds)
    assert asyncio.run(ds.client.get("/lake/v_patrons.json")).status_code == 403
    member = asyncio.run(ds.client.get("/lake/v_patrons.json", cookies=own_cookie(ds, "xmember")))
    assert member.status_code == 200 and "made-up patron" in member.text


def test_a_view_over_a_gated_table_is_open_without_the_guard(monkeypatch, tmp_path):
    """What the guard prevents: with it skipped, a signed-out reader reads the gated row through the view."""
    ds = lake_ds(monkeypatch, tmp_path, gated(), view=True)
    monkeypatch.setattr(settings, "check_views_in_gated_databases", lambda ds: _none())
    start(ds)
    r = asyncio.run(ds.client.get("/lake/v_patrons.json"))
    assert r.status_code == 200 and "made-up patron" in r.text
    assert asyncio.run(ds.client.get("/lake/patrons.json")).status_code == 403


async def _none():
    return None


def test_a_view_entry_with_only_another_action_is_not_a_gate(monkeypatch, tmp_path):
    config = gated()
    config["databases"]["lake"]["tables"]["v_patrons"] = {"permissions": {"execute-sql": False}}
    assert "v_patrons" in refused(lake_ds(monkeypatch, tmp_path, config, view=True))
    config["databases"]["lake"]["tables"]["v_patrons"] = {"permissions": {"view-table": {"groups": "patron-data"}}}
    start(lake_ds(monkeypatch, tmp_path, config, view=True))  # twin


@pytest.mark.parametrize("where", ["root", "database"])
def test_a_whole_database_allow_beside_a_table_gate_still_needs_the_view_entry(monkeypatch, tmp_path, where):
    """Found on 1.0a48: an allow over the whole database opens the view to all its readers, past the table's gate."""
    config = gated()
    if where == "root":
        config["allow"] = {"groups": "staff"}
    else:
        config["databases"]["lake"]["allow"] = {"groups": "staff"}
    assert "v_patrons" in refused(lake_ds(monkeypatch, tmp_path, config, view=True))
    # What it prevents, with the guard skipped: xstaff (not in patron-data) reads the row through the view.
    monkeypatch.setattr(settings, "check_views_in_gated_databases", lambda ds: _none())
    ds = lake_ds(monkeypatch, tmp_path, config, view=True)
    start(ds)
    r = asyncio.run(ds.client.get("/lake/v_patrons.json", cookies=own_cookie(ds, "xstaff")))
    assert r.status_code == 200 and "made-up patron" in r.text
    assert asyncio.run(ds.client.get("/lake/patrons.json", cookies=own_cookie(ds, "xstaff"))).status_code == 403


@pytest.mark.parametrize("where", ["root", "database"])
def test_a_whole_database_allow_with_no_table_gate_needs_no_view_entry(monkeypatch, tmp_path, where):
    config = {"allow_sql": False, "databases": {"lake": {"allow_sql": False}}}
    if where == "root":
        config["allow"] = {"groups": "patron-data"}
    else:
        config["databases"]["lake"]["allow"] = {"groups": "patron-data"}
    ds = lake_ds(monkeypatch, tmp_path, config, view=True)
    start(ds)
    for who in (None, "xstaff"):
        cookies = own_cookie(ds, who) if who else None
        assert asyncio.run(ds.client.get("/lake/v_patrons.json", cookies=cookies)).status_code == 403, who
    member = asyncio.run(ds.client.get("/lake/v_patrons.json", cookies=own_cookie(ds, "xmember")))
    assert member.status_code == 200


def test_a_database_permissions_gate_still_needs_the_view_entry(monkeypatch, tmp_path):
    config = {"databases": {"lake": {"allow_sql": False, "permissions": VIEW_TABLE}}}
    assert "v_patrons" in refused(lake_ds(monkeypatch, tmp_path, config, view=True))
    config["databases"]["lake"]["tables"] = {"v_patrons": {"permissions": VIEW_TABLE}}
    start(lake_ds(monkeypatch, tmp_path, config, view=True))  # twin


def test_a_view_in_an_ungated_database_needs_no_entry(monkeypatch, tmp_path):
    start(lake_ds(monkeypatch, tmp_path, {"databases": {"lake": {"tables": {"open_list": {}}}}}, view=True))


# A5: a gate must name what is there.


def test_a_gate_under_a_database_that_is_not_attached_stops_startup(monkeypatch, tmp_path):
    config = {"databases": {"laek": {"allow_sql": False, "tables": GATED}}}
    message = refused(lake_ds(monkeypatch, tmp_path, config))
    assert "'laek'" in message
    start(lake_ds(monkeypatch, tmp_path, gated()))  # twin: the right name


@pytest.mark.parametrize("name", ["patron", "Patrons"])
def test_a_gate_on_a_table_that_is_not_there_stops_startup(monkeypatch, tmp_path, name):
    config = {"databases": {"lake": {"allow_sql": False, "tables": {name: {"allow": {"groups": "patron-data"}}}}}}
    message = refused(lake_ds(monkeypatch, tmp_path, config))
    assert repr(name) in message and "'lake'" in message
    start(lake_ds(monkeypatch, tmp_path, gated()))  # twin: the right name


@pytest.mark.parametrize("action", ["vt", "view_table", "View-Table"])
def test_a_permissions_entry_naming_no_action_stops_startup(monkeypatch, tmp_path, action):
    """Found on 1.0a48: a permissions key that is not a full action name (even an abbreviation) gates nothing."""
    config = {"databases": {"lake": {"allow_sql": False, "tables": {"patrons": {"permissions": {action: {"groups": "patron-data"}}}}}}}
    message = refused(lake_ds(monkeypatch, tmp_path, config))
    assert repr(action) in message
    config["databases"]["lake"]["tables"]["patrons"]["permissions"] = VIEW_TABLE
    start(lake_ds(monkeypatch, tmp_path, config))  # twin


# A6, A7, A8.


def test_root_mode_stops_startup(monkeypatch, tmp_path):
    ds = make_ds(monkeypatch, tmp_path)
    # Set before startup, as a program building its own Datasette could. `datasette serve --root`
    # sets it after startup: see test_hooks.py and test_practice_product.py.
    ds.root_enabled = True
    assert "root_enabled" in refused(ds)
    start(make_ds(monkeypatch, tmp_path))  # twin: root_enabled is False by default


@pytest.mark.parametrize("raw", ["86401", "0", "-5", "1.5", "abc", "", " ", "1e3", "²"])
def test_an_unusable_cookie_life_stops_startup(monkeypatch, tmp_path, raw):
    assert settings.cookie_max_age(raw) is None
    monkeypatch.setattr(datasette_sierra_ils_auth, "COOKIE_MAX_AGE", settings.cookie_max_age(raw))
    message = refused(make_ds(monkeypatch, tmp_path))
    assert "SIERRA_AUTH_COOKIE_MAX_AGE" in message and "86400" in message


@pytest.mark.parametrize("raw, seconds", [(None, 86400), ("86400", 86400), ("3600", 3600), (" 60 ", 60), ("1", 1)])
def test_a_usable_cookie_life_starts(monkeypatch, tmp_path, raw, seconds):
    assert settings.cookie_max_age(raw) == seconds
    monkeypatch.setattr(datasette_sierra_ils_auth, "COOKIE_MAX_AGE", settings.cookie_max_age(raw))
    start(make_ds(monkeypatch, tmp_path))


@pytest.mark.parametrize("how", ["same path", "symlink", "default path"])
def test_the_sign_in_log_attached_as_a_database_stops_startup(monkeypatch, tmp_path, how):
    log = tmp_path / ("sierra_auth.db" if how == "default path" else "auth.db")
    make_lake(log)
    attached = log
    if how == "symlink":
        attached = tmp_path / "linked.db"
        os.symlink(log, attached)
    ds = make_ds(monkeypatch, tmp_path, files=[str(attached)])
    if how == "default path":
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("SIERRA_AUTH_DB_PATH")
    message = refused(ds)
    assert "SIERRA_AUTH_DB_PATH" in message
    assert {"_schema_version", "auth_log"}.isdisjoint(_tables(log))  # nothing written into it
    # Twin: the same database with the log somewhere else starts.
    twin = make_ds(monkeypatch, tmp_path, files=[str(attached)])
    monkeypatch.setenv("SIERRA_AUTH_DB_PATH", str(tmp_path / "elsewhere.db"))
    start(twin)


def _tables(path):
    import sqlite3

    conn = sqlite3.connect(path)
    try:
        return {r[0] for r in conn.execute("select name from sqlite_master")}
    finally:
        conn.close()
