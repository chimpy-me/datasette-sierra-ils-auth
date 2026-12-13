"""
Datasette plugin for authenticating staff users against Sierra ILS REST API.
"""

import math
import os
import sqlite3
import time

from datasette import Response, hookimpl
from datasette.permissions import PermissionSQL
from datasette.utils import StartupError, request_wants_json
from itsdangerous import BadSignature
from sierra_ils_utils import SierraAPI

from . import settings
from .groups_file import FileState, GroupsFile
from .sign_in_log import NotASignInLog, ScrubIncomplete, SignInLog
from .superusers import SUPERUSER_ACTIONS, is_superuser

PLUGIN_NAME = "datasette-sierra-ils-auth"

COOKIE_NAME = os.environ.get("SIERRA_AUTH_COOKIE_NAME", "ds_sierra_auth")
# Seconds, from 1 to 86400; None when SIERRA_AUTH_COOKIE_MAX_AGE is not usable, and then startup stops.
COOKIE_MAX_AGE = settings.cookie_max_age(os.environ.get("SIERRA_AUTH_COOKIE_MAX_AGE"))
COOKIE_NAMESPACE = "sierra-auth-2"
# A cookie stamped further ahead than this is nobody (clock skew between hosts allowed).
COOKIE_FUTURE_TOLERANCE = 60


def get_sign_in_log(datasette) -> SignInLog:
    """One SignInLog per Datasette instance, at SIERRA_AUTH_DB_PATH (default: sierra_auth.db here)."""
    if getattr(datasette, "_sierra_sign_in_log", None) is None:
        datasette._sierra_sign_in_log = SignInLog(settings.sign_in_log_path())
    return datasette._sierra_sign_in_log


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

    async def inner():
        # Async because some guards look inside the attached databases (views, table names).
        await settings.check_startup(datasette, COOKIE_MAX_AGE)
        try:
            get_sign_in_log(datasette)  # the old tables are scrubbed now, not at the first sign-in
        except NotASignInLog as e:
            raise StartupError(
                f"{PLUGIN_NAME}: SIERRA_AUTH_DB_PATH names a file that is not a sign-in log: {e}. "
                "Point SIERRA_AUTH_DB_PATH at the sign-in log's own file."
            ) from e
        except (OSError, sqlite3.Error, ScrubIncomplete) as e:
            raise StartupError(
                f"{PLUGIN_NAME}: the sign-in log cannot be opened or cleaned of its old tables ({e}). "
                "Check that SIERRA_AUTH_DB_PATH names a writable file and that nothing else is using it, "
                "then start again."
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

    return inner


def _session(payload, environment: str, system: str) -> tuple[str, bool] | None:
    """(login, held staff at sign-in) from a session cookie's payload, or None if it names nobody.

    The cookie must be for this product's environment and identity system: the
    same name in another system is a different person.
    """
    if not isinstance(payload, dict):
        return None
    name, ts, env = payload.get("id"), payload.get("ts"), payload.get("env")
    if not isinstance(name, str) or not name:
        return None
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        return None
    try:
        ts = float(ts)  # an int too large for a float raises OverflowError
    except OverflowError:
        return None
    if not math.isfinite(ts):
        return None
    if not isinstance(env, str) or env != environment:
        return None
    if payload.get("system") != system:
        return None
    age = time.time() - ts
    if age > COOKIE_MAX_AGE or -age > COOKIE_FUTURE_TOLERANCE:
        return None
    return name, payload.get("staff") is True


@hookimpl
def actor_from_request(datasette, request):
    """The signed-in person, with their groups from the staff-groups file, read on every request.

    A file that cannot be used keeps `staff` for a person who held it at sign-in
    (the cookie says so), and no group for anyone else.

    While Datasette's root mode is on, nobody is signed in: Datasette would give
    a login named `root` every permission. `datasette serve --root` switches it
    on after the startup hooks, so the startup guard cannot see it.
    """
    if datasette.root_enabled:
        return None
    cookie = request.cookies.get(COOKIE_NAME)
    if not cookie:
        return None
    try:
        payload = datasette.unsign(cookie, COOKIE_NAMESPACE)
    except BadSignature:
        return None
    s = settings.load(datasette)
    session = _session(payload, s.environment, s.system)
    if session is None:
        return None
    name, held_staff = session
    view = get_groups_file(datasette).view()
    if view.state is FileState.UNUSABLE:
        groups = ["staff"] if held_staff else []
    else:
        groups = view.groups_for(s.system, name)
        if groups is None:
            return None
    actor = {"id": name, "display": name, "groups": groups}
    # superuser needs the groups file GOOD and the person in it (both hold here when GOOD).
    if view.state is FileState.GOOD and is_superuser(s.superusers_path, s.system, name):
        actor["roles"] = ["superuser"]
    return actor


@hookimpl
def permission_resources_sql(datasette, actor, action):
    """A superuser is allowed the maintenance actions in SUPERUSER_ACTIONS, and nothing else."""
    if action not in SUPERUSER_ACTIONS:
        return None
    if not isinstance(actor, dict) or "superuser" not in (actor.get("roles") or []):
        return None
    return PermissionSQL.allow(reason="superuser: looks after the software")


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
    """Log in for a signed-out visitor, Log out for a signed-in one; both while a cookie is nobody for now."""
    log_in = {"href": datasette.urls.path("/-/sierra-auth/login"), "label": "Log in"}
    log_out = {"href": datasette.urls.path("/-/sierra-auth/logout"), "label": "Log out"}
    if actor:
        return [log_out]
    if request and COOKIE_NAME in request.cookies:
        return [log_in, log_out]
    return [log_in]


@hookimpl
def extra_template_vars():
    """Hide Datasette's own Log out button, shown for a left-over `ds_actor` cookie: it would not sign anyone out here."""
    return {"show_logout": False}


REFUSED = "You are signed in as {}, but this page needs access your login does not have."
NOTICES = {
    FileState.STALE: "The staff list is out of date, so only basic staff access is on for now.",
    FileState.UNUSABLE: "The staff list is missing or cannot be used, so only basic staff access is on for now.",
}


@hookimpl
def forbidden(datasette, request, message):
    """A signed-in person on an HTML page is told who they are signed in as.

    CSV, TSV and JSON addresses, and signed-out visitors, get Datasette's own answer.
    """
    actor = request.actor
    if not isinstance(actor, dict) or not actor.get("id"):
        return None
    if request.path.split("?")[0].endswith((".csv", ".tsv")) or request_wants_json(request):
        return None

    async def inner():
        headers = {}
        datasette.add_cors_headers(request, headers)
        html = await datasette.render_template(
            "sierra_auth_error.html", {"error": REFUSED.format(actor["id"])}, request=request
        )
        return Response.html(html, status=403, headers=headers)

    return inner


def _notice(datasette, request) -> str | None:
    """The notice for a signed-in person while the groups file is not GOOD."""
    if not request.actor:
        return None
    text = NOTICES.get(get_groups_file(datasette).view().state)
    return f'<p class="message-warning">{text}</p>' if text else None


@hookimpl
def top_homepage(datasette, request):
    return _notice(datasette, request)


@hookimpl
def top_database(datasette, request, database):
    return _notice(datasette, request)


@hookimpl
def top_table(datasette, request, database, table):
    return _notice(datasette, request)


@hookimpl
def top_row(datasette, request, database, table, row):
    return _notice(datasette, request)


@hookimpl
def top_query(datasette, request, database, sql):
    return _notice(datasette, request)


@hookimpl
def top_stored_query(datasette, request, database, query_name):
    return _notice(datasette, request)


# Design 13a item 1: Datasette's own cookie plugin turns a signed `ds_actor` cookie
# into a signed-in person. This add-on's cookie must be the only way to become one,
# so that plugin is blocked, for the whole process.
# These two lines MUST stay the last lines of this module, after every hook function:
# `from datasette.plugins import pm` can run Datasette's entry-point loading, which
# registers this module while it is half-loaded, with no hooks yet, while
# `pm.has_plugin` still says True. At the very end both import orders give every hook.
from datasette.plugins import pm  # noqa: E402

pm.set_blocked("datasette.actor_auth_cookie")
