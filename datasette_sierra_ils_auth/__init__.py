"""
Datasette plugin for authenticating staff users against Sierra ILS REST API.
"""

import math
import os
import sqlite3
import time
from pathlib import Path

from datasette import hookimpl
from datasette.utils import StartupError
from itsdangerous import BadSignature
from sierra_ils_utils import SierraAPI

from . import settings
from .groups_file import FileState, GroupsFile
from .sign_in_log import ScrubIncomplete, SignInLog

PLUGIN_NAME = "datasette-sierra-ils-auth"

COOKIE_NAME = os.environ.get("SIERRA_AUTH_COOKIE_NAME", "ds_sierra_auth")
COOKIE_MAX_AGE = int(os.environ.get("SIERRA_AUTH_COOKIE_MAX_AGE", 86400))
COOKIE_NAMESPACE = "sierra-auth-2"
# A cookie stamped further ahead than this is nobody (clock skew between hosts allowed).
COOKIE_FUTURE_TOLERANCE = 60


def get_sign_in_log(datasette) -> SignInLog:
    """One SignInLog per Datasette instance, at SIERRA_AUTH_DB_PATH (default: sierra_auth.db here)."""
    if getattr(datasette, "_sierra_sign_in_log", None) is None:
        db_path = os.environ.get("SIERRA_AUTH_DB_PATH") or Path.cwd() / "sierra_auth.db"
        datasette._sierra_sign_in_log = SignInLog(Path(db_path))
    return datasette._sierra_sign_in_log


def get_plugin_config(datasette) -> dict:
    """Plugin config (`plugins: datasette-sierra-ils-auth:`)."""
    return datasette.plugin_config(PLUGIN_NAME) or {}


def get_groups_file(datasette) -> GroupsFile:
    """One GroupsFile per Datasette instance."""
    if getattr(datasette, "_sierra_groups_file", None) is None:
        s = settings.load(datasette)
        datasette._sierra_groups_file = GroupsFile(s.groups_path, s.environment)
    return datasette._sierra_groups_file


def get_sierra_client(datasette) -> SierraAPI | None:
    """Get the shared Sierra API client, or None if not configured."""
    return getattr(datasette, "_sierra_client", None)


@hookimpl
def startup(datasette):
    """Check the configuration, then initialize the Sierra API client."""
    settings.check_startup(datasette)
    try:
        get_sign_in_log(datasette)  # the old tables are scrubbed now, not at the first sign-in
    except (OSError, sqlite3.Error, ScrubIncomplete) as e:
        raise StartupError(
            f"{PLUGIN_NAME}: the sign-in log cannot be opened or cleaned of its old tables ({e}). "
            "Check that SIERRA_AUTH_DB_PATH names a writable file and that nothing else is using it, then start again."
        ) from e

    base_url = os.environ.get("SIERRA_API_BASE")
    client_key = os.environ.get("SIERRA_CLIENT_KEY")
    client_secret = os.environ.get("SIERRA_CLIENT_SECRET")

    if all([base_url, client_key, client_secret]):
        datasette._sierra_client = SierraAPI(
            base_url=base_url,
            client_id=client_key,
            client_secret=client_secret,
        )
    else:
        datasette._sierra_client = None


def _session_name(payload, environment: str) -> str | None:
    """The login a session cookie's payload names, or None if it names nobody."""
    if not isinstance(payload, dict):
        return None
    name, ts, env = payload.get("id"), payload.get("ts"), payload.get("env")
    if not isinstance(name, str) or not name:
        return None
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
        return None
    if not isinstance(env, str) or env != environment:
        return None
    age = time.time() - ts
    if age > COOKIE_MAX_AGE or -age > COOKIE_FUTURE_TOLERANCE:
        return None
    return name


@hookimpl
def actor_from_request(datasette, request):
    """The signed-in person, with their groups from the staff-groups file, read on every request.

    A file that cannot be used keeps anyone holding a good cookie at "staff".
    """
    cookie = request.cookies.get(COOKIE_NAME)
    if not cookie:
        return None
    try:
        payload = datasette.unsign(cookie, COOKIE_NAMESPACE)
    except BadSignature:
        return None
    s = settings.load(datasette)
    name = _session_name(payload, s.environment)
    if name is None:
        return None
    view = get_groups_file(datasette).view()
    if view.state is FileState.UNUSABLE:
        groups = ["staff"]
    else:
        groups = view.groups_for(s.system, name)
        if groups is None:
            return None
    return {"id": name, "display_name": name, "groups": groups}


@hookimpl
def register_routes():
    """Register the sign-in and sign-out routes."""
    from .views import login, logout

    return [
        (r"^/-/sierra-auth/login$", login),
        (r"^/-/sierra-auth/logout$", logout),
    ]


@hookimpl
def menu_links(datasette, actor, request):
    """Log in for a signed-out visitor, Log out for a signed-in one."""
    if actor:
        return [{"href": datasette.urls.path("/-/sierra-auth/logout"), "label": "Log out"}]
    return [{"href": datasette.urls.path("/-/sierra-auth/login"), "label": "Log in"}]


@hookimpl
def forbidden(datasette, request, message):
    """Datasette's own 403 page applies for now."""
    return None


# Design 13a item 1: Datasette's own cookie plugin turns a signed `ds_actor` cookie
# into a signed-in person. This add-on's cookie must be the only way to become one,
# so that plugin is blocked, for the whole process.
# These two lines MUST stay the last lines of this module, after every hook function:
# `from datasette.plugins import pm` can run Datasette's entry-point loading, which
# registers this module while it is half-loaded, with no hooks yet, while
# `pm.has_plugin` still says True. At the very end both import orders give every hook.
from datasette.plugins import pm  # noqa: E402

pm.set_blocked("datasette.actor_auth_cookie")
