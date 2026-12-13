"""The add-on's settings and the checks that stop Datasette starting with an unsafe configuration.

Every message names the setting and what to change. None prints a setting's
value: plugin settings may come from the process environment.
"""

from __future__ import annotations

import os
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


def _gates(block) -> bool:
    """A config block (root, database or table) that holds an allow or permissions key."""
    return isinstance(block, dict) and any(k in block for k in GATE_KEYS)


def _names_view_table(block) -> bool:
    permissions = block.get("permissions") if isinstance(block, dict) else None
    return isinstance(permissions, dict) and "view-table" in permissions


def _tables(db_config: dict) -> list:
    tables = db_config.get("tables")
    return list(tables.values()) if isinstance(tables, dict) else []


def _sql_gated(config: dict, db_config: dict) -> bool:
    """A database whose tables free-form SQL could read past a gate.

    Gated: a table with an allow or permissions key, or a permissions block
    naming view-table on the database or at the root.
    """
    return (
        any(_gates(t) for t in _tables(db_config))
        or _names_view_table(db_config)
        or _names_view_table(config)
    )


def _anything_gated(config: dict) -> bool:
    """Any allow or permissions key at the root, on any database, or on any table."""
    if _gates(config):
        return True
    databases = config.get("databases")
    if not isinstance(databases, dict):
        return False
    return any(_gates(d) or any(_gates(t) for t in _tables(d)) for d in databases.values() if isinstance(d, dict))


def check_sql_is_off_beside_gated_tables(datasette) -> None:
    """Free-form SQL must be off for every database that gates a table.

    Datasette 1.0a48 lets a database's own allow_sql (true, or an allow block)
    answer queries even when allow_sql is false at the top level or the setting
    default_allow_sql is off. So the database must say false itself, or say
    nothing and leave it to the top level or the setting.
    """
    config = datasette.config or {}
    databases = config.get("databases")
    if not isinstance(databases, dict):
        return
    for name, db_config in databases.items():
        if not isinstance(db_config, dict) or not _sql_gated(config, db_config):
            continue
        if "allow_sql" in db_config:
            if db_config["allow_sql"] is False:
                continue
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


def check_no_local_password() -> None:
    """The built-in admin password is gone; a deployment still setting it must say so out loud."""
    if os.environ.get("SIERRA_AUTH_ADMIN_PASSWORD") is not None:
        raise _fail(
            "the environment variable SIERRA_AUTH_ADMIN_PASSWORD is retired; remove it. "
            "Staff sign in with their Sierra login and password, and the staff-groups file says who may."
        )


def check_startup(datasette) -> Settings:
    """Every startup guard, in order. Returns the checked settings."""
    loaded = load(datasette)
    check_no_local_password()
    if datasette.setting("allow_signed_tokens") is not False:
        raise _fail("turn the Datasette setting allow_signed_tokens off (--setting allow_signed_tokens off).")
    check_sql_is_off_beside_gated_tables(datasette)
    check_no_cross_database_queries_beside_gated_tables(datasette)
    return loaded
