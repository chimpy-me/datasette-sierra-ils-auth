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


def _has_gated_table(db_config: dict) -> bool:
    tables = db_config.get("tables")
    return isinstance(tables, dict) and any(isinstance(t, dict) and "allow" in t for t in tables.values())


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
        if not isinstance(db_config, dict) or not _has_gated_table(db_config):
            continue
        if "allow_sql" in db_config:
            if db_config["allow_sql"] is False:
                continue
        elif config.get("allow_sql") is False or datasette.setting("default_allow_sql") is False:
            continue
        raise _fail(
            f"database {name!r} gives a table an allow block but leaves free-form SQL on; "
            f"set allow_sql: false on that database."
        )


def check_no_cross_database_queries_beside_gated_tables(datasette) -> None:
    """Cross-database queries must be off when any table is gated.

    With crossdb on, every database is attached to _memory, and free-form SQL
    there reads a gated table whatever allow_sql says on that table's database.
    """
    if not datasette.crossdb:
        return
    databases = (datasette.config or {}).get("databases")
    if isinstance(databases, dict) and any(isinstance(d, dict) and _has_gated_table(d) for d in databases.values()):
        raise _fail("a table has an allow block, so cross-database queries must be off; remove --crossdb.")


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
