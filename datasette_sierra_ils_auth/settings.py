"""The add-on's settings and the checks that stop Datasette starting with an unsafe configuration.

Every message names the setting and what to change. None prints a setting's
value: plugin settings may come from the process environment.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from datasette.utils import StartupError

PLUGIN_NAME = "datasette-sierra-ils-auth"
ENVIRONMENTS = ("prod", "dev")
RETIRED = ("default_role", "seed_roles")


@dataclass(frozen=True)
class Settings:
    groups_path: Path
    environment: str
    system: str = "sierra"
    superusers_path: Path | None = None
    trust_forwarded: bool = False


def _fail(message: str) -> StartupError:
    return StartupError(f"{PLUGIN_NAME}: {message}")


def load(datasette) -> Settings:
    """The plugin settings, checked. Raises StartupError naming what to change."""
    cfg = datasette.plugin_config(PLUGIN_NAME) or {}
    for name in RETIRED:
        if name in cfg:
            raise _fail(
                f"the setting {name} is retired; remove it from the plugin's settings. "
                "A person's groups now come from the staff-groups file."
            )
    groups_path = cfg.get("groups_path")
    if not isinstance(groups_path, str) or not groups_path.strip():
        raise _fail("set groups_path to the path of the staff-groups file.")
    environment = cfg.get("environment")
    if environment not in ENVIRONMENTS:
        raise _fail("set environment to prod or dev.")
    system = cfg.get("system", "sierra")
    if not isinstance(system, str) or not system.strip():
        raise _fail("system, when set, must be a non-empty name such as sierra.")
    superusers_path = cfg.get("superusers_path")
    if superusers_path is not None and (not isinstance(superusers_path, str) or not superusers_path.strip()):
        raise _fail("superusers_path, when set, must be a path.")
    trust_forwarded = cfg.get("trust_forwarded", False)
    if not isinstance(trust_forwarded, bool):
        raise _fail("trust_forwarded, when set, must be true or false.")
    return Settings(
        groups_path=Path(groups_path),
        environment=environment,
        system=system,
        superusers_path=Path(superusers_path) if superusers_path is not None else None,
        trust_forwarded=trust_forwarded,
    )


GATE_KEYS = ("allow", "permissions")
# Datasette's own databases: _internal holds its catalog, _memory is empty unless --crossdb.
NOT_PRODUCT_DATABASES = ("_internal", "_memory")
COOKIE_MAX_AGE_LIMIT = 86400  # 24 hours
_WHOLE_NUMBER = re.compile(r"[0-9]+")


def cookie_max_age(raw: str | None) -> int | None:
    """Seconds from SIERRA_AUTH_COOKIE_MAX_AGE: 86400 when unset; None when not a whole number from 1 to 86400."""
    if raw is None:
        return COOKIE_MAX_AGE_LIMIT
    text = raw.strip()
    if not _WHOLE_NUMBER.fullmatch(text):
        return None
    seconds = int(text)
    return seconds if 1 <= seconds <= COOKIE_MAX_AGE_LIMIT else None


def sign_in_log_path() -> Path:
    """Where the sign-in log lives: SIERRA_AUTH_DB_PATH, or sierra_auth.db in the working directory."""
    return Path(os.environ.get("SIERRA_AUTH_DB_PATH") or Path.cwd() / "sierra_auth.db")


def _gates(block) -> bool:
    """A config block (root, database or table) that holds an allow or permissions key."""
    return isinstance(block, dict) and any(k in block for k in GATE_KEYS)


def _permissions(block) -> dict:
    permissions = block.get("permissions") if isinstance(block, dict) else None
    return permissions if isinstance(permissions, dict) else {}


def _names_view_table(block) -> bool:
    return "view-table" in _permissions(block)


def _grants_sql(block) -> bool:
    """A permissions block with an execute-sql entry of any value but false."""
    permissions = _permissions(block)
    return "execute-sql" in permissions and permissions["execute-sql"] is not False


def _tables(db_config: dict) -> list:
    tables = db_config.get("tables")
    return list(tables.values()) if isinstance(tables, dict) else []


def _table_items(db_config: dict) -> list:
    tables = db_config.get("tables")
    return list(tables.items()) if isinstance(tables, dict) else []


def _databases(config: dict) -> dict:
    databases = config.get("databases")
    return {k: v for k, v in databases.items() if isinstance(v, dict)} if isinstance(databases, dict) else {}


def _attached(datasette) -> list:
    """Names of the attached product databases (Datasette's own left out)."""
    return [name for name in datasette.databases if name not in NOT_PRODUCT_DATABASES]


def _db_config(config: dict, name: str) -> dict:
    return _databases(config).get(name, {})


def _root_gates_every_database(config: dict) -> bool:
    """An allow block, or a permissions block naming view-table, at the top: it reaches every database."""
    return "allow" in config or _names_view_table(config)


def _has_table_gate(db_config: dict) -> bool:
    return any(_gates(t) for t in _tables(db_config))


def _sql_gated(config: dict, db_config: dict) -> bool:
    """A database whose tables free-form SQL could read past a gate.

    Gated: a gate at the top (allow, or permissions naming view-table), a table
    with an allow or permissions key, or a permissions block naming view-table
    on the database.
    """
    return _root_gates_every_database(config) or _has_table_gate(db_config) or _names_view_table(db_config)


def _permission_blocks(config: dict):
    """(where, permissions block) for every permissions block: top, databases, tables, queries."""
    yield "the top of the configuration", _permissions(config)
    for db_name, db_config in _databases(config).items():
        yield f"database {db_name!r}", _permissions(db_config)
        for table, table_config in _table_items(db_config):
            yield f"{db_name}/{table}", _permissions(table_config)
        queries = db_config.get("queries")
        if isinstance(queries, dict):
            for query, query_config in queries.items():
                yield f"query {db_name}/{query}", _permissions(query_config)


def _anything_gated(config: dict) -> bool:
    """Any allow or permissions key at the root, on any database, or on any table."""
    if _gates(config):
        return True
    databases = config.get("databases")
    if not isinstance(databases, dict):
        return False
    return any(_gates(d) or any(_gates(t) for t in _tables(d)) for d in databases.values() if isinstance(d, dict))


def check_signed_tokens_off(datasette) -> None:
    if datasette.setting("allow_signed_tokens") is not False:
        raise _fail("turn the Datasette setting allow_signed_tokens off (--setting allow_signed_tokens off).")


def check_root_mode_off(datasette) -> None:
    """With datasette.root_enabled set, any actor whose id is "root" may do anything.

    This sees only a flag set before startup, by a program that builds its own Datasette.
    `datasette serve --root` sets it after the startup hooks; actor_from_request covers that.
    """
    if getattr(datasette, "root_enabled", False):
        raise _fail(
            "Datasette's root mode is on before startup (datasette.root_enabled is true), which would give every "
            "permission to a login named root; leave it off."
        )


def check_cookie_max_age(seconds: int | None) -> None:
    if seconds is None:
        raise _fail(
            f"SIERRA_AUTH_COOKIE_MAX_AGE must be a whole number of seconds from 1 to {COOKIE_MAX_AGE_LIMIT} "
            "(24 hours); correct it or leave it unset."
        )


def check_sign_in_log_not_attached(datasette) -> None:
    """The sign-in log must not also be served as a database: everyone could read it."""
    log = sign_in_log_path()
    log_resolved = log.resolve()
    for name, db in datasette.databases.items():
        path = getattr(db, "path", None)
        if getattr(db, "is_memory", False) or not path:
            continue
        same = Path(path).resolve() == log_resolved
        if not same and log.exists() and Path(path).exists():
            same = os.path.samefile(path, log)
        if same:
            raise _fail(
                f"the sign-in log database is also attached to Datasette as database {name!r}, "
                "so anyone could read it; point SIERRA_AUTH_DB_PATH at another file "
                "(the default is sierra_auth.db in the working directory), or stop attaching that file."
            )


async def check_gates_name_what_is_there(datasette) -> None:
    """A gate that names no real database, table, view or action gates nothing, and the data stays open."""
    config = datasette.config or {}
    for where, permissions in _permission_blocks(config):
        for action in permissions:
            if action not in datasette.actions:
                raise _fail(
                    f"a permissions block on {where} names {action!r}, which is not a Datasette action, "
                    "so it gates nothing; use the action's full name, such as view-table."
                )
    for db_name, db_config in _databases(config).items():
        gated_tables = [t for t, block in _table_items(db_config) if _gates(block)]
        if db_name not in datasette.databases:
            if _gates(db_config) or gated_tables:
                raise _fail(
                    f"the configuration gates database {db_name!r}, but no database of that name is attached; "
                    "correct the name under databases (names match exactly), or attach the database."
                )
            continue
        if not gated_tables:
            continue
        db = datasette.databases[db_name]
        present = set(await db.table_names()) | set(await db.view_names())
        for table in gated_tables:
            if table not in present:
                raise _fail(
                    f"the configuration gates {table!r} in database {db_name!r}, but it has no table or view "
                    "of that name; correct the name under tables (names match exactly, case included)."
                )


def check_sql_is_off_beside_gated_tables(datasette) -> None:
    """Free-form SQL must be off for every attached database that gates a table.

    Datasette 1.0a48 lets a database's own allow_sql (true, or an allow block),
    or its own permissions entry for execute-sql, answer queries even when
    allow_sql is false at the top level or the setting default_allow_sql is off.
    So the database must say allow_sql: false itself, or say nothing and leave
    it to the top level or the setting. A gate at the top reaches every
    attached database, named under databases or not.
    """
    config = datasette.config or {}
    for name in _attached(datasette):
        db_config = _db_config(config, name)
        if not _sql_gated(config, db_config):
            continue
        for table, table_config in _table_items(db_config):
            if _grants_sql(table_config):
                raise _fail(
                    f"database {name!r} gates a table, and the permissions block on {name}/{table} "
                    "has an execute-sql entry; remove that entry or set it to false."
                )
        if "allow_sql" in db_config:
            if db_config["allow_sql"] is False:
                continue  # beats the database's own execute-sql entry (checked on 1.0a48)
        elif _grants_sql(db_config):
            raise _fail(
                f"database {name!r} gates a table, and its permissions block has an execute-sql entry, "
                "which turns free-form SQL on; remove that entry and set allow_sql: false on that database."
            )
        elif config.get("allow_sql") is False or datasette.setting("default_allow_sql") is False:
            continue
        raise _fail(
            f"database {name!r} gates a table (allow or permissions) but leaves free-form SQL on; "
            f"set allow_sql: false on that database."
        )


def check_no_cross_database_queries_beside_gated_tables(datasette) -> None:
    """Cross-database queries must be off when anything is gated.

    With crossdb on, every database is attached to _memory, and free-form SQL
    there reads a gated table whatever allow_sql says on that table's database.
    """
    if datasette.crossdb and _anything_gated(datasette.config or {}):
        raise _fail(
            "the configuration gates something (an allow or permissions block), "
            "so cross-database queries must be off; remove --crossdb."
        )


def check_no_downloads_beside_gates(datasette) -> None:
    """When anything is gated, nobody may download a database file.

    view-database-download is allowed by default and no table gate touches it:
    an immutable database (-i) is handed out whole. Only the setting stops it.
    """
    config = datasette.config or {}
    if not _anything_gated(config):
        return
    if datasette.setting("default_allow_download") is not False:
        raise _fail(
            "the configuration gates something, so database downloads must be off; "
            "start with --setting default_allow_download off."
        )
    for where, permissions in _permission_blocks(config):
        if "view-database-download" in permissions:
            raise _fail(
                f"the configuration gates something, but the permissions block on {where} names "
                "view-database-download; remove that entry."
            )


def _gates_view(block) -> bool:
    return isinstance(block, dict) and ("allow" in block or _names_view_table(block))


async def check_views_in_gated_databases(datasette) -> None:
    """Each view in a gated database needs its own allow (or permissions naming view-table) entry.

    A view is its own resource: a table's gate does not reach a view that reads
    the table, and the add-on cannot tell which tables a view reads. The one
    exception: an allow over the whole database (at the top or on the
    database) with no table in it gated on its own. Then every table and view
    gets the same rule. With a table gated on its own, the whole-database allow
    would still open the view to everyone it lets in (checked on 1.0a48).
    """
    config = datasette.config or {}
    for name in _attached(datasette):
        db_config = _db_config(config, name)
        if not _sql_gated(config, db_config):
            continue
        whole = "allow" in config or "allow" in db_config
        if whole and not _has_table_gate(db_config):
            continue
        entries = dict(_table_items(db_config))
        for view in sorted(await datasette.databases[name].view_names()):
            if not _gates_view(entries.get(view)):
                raise _fail(
                    f"database {name!r} gates a table, and its view {view!r} has no allow entry of its own; "
                    "a view is read separately from the tables it uses, so add an allow block "
                    f"(or permissions naming view-table) for {view!r} under that database's tables."
                )


def check_no_local_password() -> None:
    """The built-in admin password is gone; a deployment still setting it must say so out loud."""
    if os.environ.get("SIERRA_AUTH_ADMIN_PASSWORD") is not None:
        raise _fail(
            "the environment variable SIERRA_AUTH_ADMIN_PASSWORD is retired; remove it. "
            "Staff sign in with their Sierra login and password, and the staff-groups file says who may."
        )


async def check_startup(datasette, cookie_max_age_seconds: int | None = COOKIE_MAX_AGE_LIMIT) -> Settings:
    """Every startup guard, in the order the README lists them. Returns the checked settings.

    Runs once, from the startup hook; the checks that look inside a database run here too.
    """
    loaded = load(datasette)  # guards 1 and 2 (settings; retired settings)
    check_no_local_password()  # guard 2
    check_signed_tokens_off(datasette)  # 3
    check_root_mode_off(datasette)  # 4
    check_cookie_max_age(cookie_max_age_seconds)  # 5
    check_sign_in_log_not_attached(datasette)  # 6
    await check_gates_name_what_is_there(datasette)  # 7
    check_sql_is_off_beside_gated_tables(datasette)  # 8
    check_no_cross_database_queries_beside_gated_tables(datasette)  # 9
    check_no_downloads_beside_gates(datasette)  # 10
    await check_views_in_gated_databases(datasette)  # 11
    return loaded
