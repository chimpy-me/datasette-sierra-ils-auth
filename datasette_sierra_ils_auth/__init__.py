"""
Datasette plugin for authenticating staff users against Sierra ILS REST API.
"""

import math
import os
import time
from pathlib import Path

from datasette import hookimpl
from itsdangerous import BadSignature
from sierra_ils_utils import SierraAPI

from . import settings
from .auth_db import AuthDB
from .groups_file import FileState, GroupsFile

PLUGIN_NAME = "datasette-sierra-ils-auth"

COOKIE_NAME = os.environ.get("SIERRA_AUTH_COOKIE_NAME", "ds_sierra_auth")
COOKIE_MAX_AGE = int(os.environ.get("SIERRA_AUTH_COOKIE_MAX_AGE", 86400))
COOKIE_NAMESPACE = "sierra-auth-2"
# A cookie stamped further ahead than this is nobody (clock skew between hosts allowed).
COOKIE_FUTURE_TOLERANCE = 60


def get_auth_db(datasette) -> AuthDB:
    """Get or create AuthDB instance."""
    db_path = os.environ.get("SIERRA_AUTH_DB_PATH")
    if not db_path:
        # Default to current working directory
        db_path = Path.cwd() / "sierra_auth.db"
    return AuthDB(Path(db_path))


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
    """Check the configuration, then initialize the Sierra API client and admin account."""
    settings.check_startup(datasette)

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

    # Create/update built-in admin account if password is configured
    admin_password = os.environ.get("SIERRA_AUTH_ADMIN_PASSWORD")
    if admin_password:
        auth_db = get_auth_db(datasette)
        auth_db.create_or_update_admin(admin_password)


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
    """Register login/logout and admin routes."""
    from .views import login, logout, admin_users, admin_user_edit

    return [
        (r"^/-/sierra-auth/login$", login),
        (r"^/-/sierra-auth/logout$", logout),
        (r"^/-/sierra-auth/admin/users$", admin_users),
        (r"^/-/sierra-auth/admin/users/(?P<user_id>\d+)$", admin_user_edit),
    ]


@hookimpl
def menu_links(datasette, actor, request):
    """Add login/logout and admin links to the menu."""
    if actor:
        links = []
        # Add admin link if user has permission
        if "admin" in actor.get("roles", []) or "manage-users" in actor.get("_permissions", []):
            links.append({"href": datasette.urls.path("/-/sierra-auth/admin/users"), "label": "Manage users"})
        links.append({"href": datasette.urls.path("/-/sierra-auth/logout"), "label": "Log out"})
        return links
    else:
        return [
            {"href": datasette.urls.path("/-/sierra-auth/login"), "label": "Log in"},
        ]


@hookimpl
def forbidden(datasette, request, message):
    """Explain a 403 to a signed-in user who has no role yet.

    Returns None when there is no actor, so Datasette's default page applies.
    """
    actor = request.actor
    if not has_no_role(actor):
        return None

    async def inner():
        return await no_role_response(datasette, request, actor)

    return inner


def has_no_role(actor) -> bool:
    """A signed-in actor holding no role and no permission."""
    return bool(actor) and not actor.get("roles") and not actor.get("_permissions")


async def no_role_response(datasette, request, actor):
    from datasette import Response

    return Response.html(
        await datasette.render_template(
            "sierra_auth_error.html",
            {
                "error": (
                    f"You are signed in as {actor.get('id')} but have no role yet; "
                    "ask the administrator."
                )
            },
            request=request,
        ),
        status=403,
    )


# Design 13a item 1: Datasette's own cookie plugin turns a signed `ds_actor` cookie
# into a signed-in person. This add-on's cookie must be the only way to become one,
# so that plugin is blocked, for the whole process.
# These two lines MUST stay the last lines of this module, after every hook function:
# `from datasette.plugins import pm` can run Datasette's entry-point loading, which
# registers this module while it is half-loaded, with no hooks yet, while
# `pm.has_plugin` still says True. At the very end both import orders give every hook.
from datasette.plugins import pm  # noqa: E402

pm.set_blocked("datasette.actor_auth_cookie")
