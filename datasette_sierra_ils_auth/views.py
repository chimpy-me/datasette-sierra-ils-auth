"""
Login and logout route handlers.
"""

import os
import time

from datasette import Response

from .groups_file import FileState
from .throttle import Throttle
from . import settings
from . import (
    COOKIE_NAME,
    COOKIE_MAX_AGE,
    COOKIE_NAMESPACE,
    get_sign_in_log,
    get_groups_file,
    get_sierra_client,
)

LOGIN_PATH = "/-/sierra-auth/login"


def get_throttle(datasette) -> Throttle:
    """One throttle per Datasette instance."""
    if getattr(datasette, "_sierra_throttle", None) is None:
        datasette._sierra_throttle = Throttle()
    return datasette._sierra_throttle


def client_address(datasette, request) -> str:
    """Last X-Forwarded-For hop when trust_forwarded is set, else the socket peer.

    Last, not first: a trusted reverse proxy appends the address it saw, so the
    rightmost entry is the client and earlier ones are client-supplied.
    """
    if settings.load(datasette).trust_forwarded:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            last = forwarded.split(",")[-1].strip()
            if last:
                return last
    client = request.scope.get("client")
    return (client[0] if client else None) or ""


WORDS_WRONG = "That login or password is not right. Capital letters matter in both."
WORDS_REFUSED = (
    "Your password is right, but this login is not on the staff list for this site. "
    "If it should be, ask the ILS team."
)
WORDS_CLOSED = "Sign-in is closed for now because the staff list is missing or cannot be used."
WORDS_CLOSED_ROOT = (
    "Sign-in is closed for now because this site is running in a maintenance mode. Please tell the ILS team."
)


def _closed(datasette, view) -> tuple[str, str] | None:
    """(words for the page, detail for the log) while nobody can sign in, else None."""
    if datasette.root_enabled:  # actor_from_request makes everyone nobody, so a sign-in would do nothing
        return WORDS_CLOSED_ROOT, "root mode is on (--root)"
    if view.state is FileState.UNUSABLE:
        return WORDS_CLOSED, f"staff list unusable: {view.reason}"
    return None


async def _page(datasette, request, error, status=200):
    return Response.html(
        await datasette.render_template("sierra_auth_login.html", {"error": error}, request=request),
        status=status,
    )


async def login(datasette, request):
    """Handle login form display and submission.

    Order in a POST: throttle; empty fields; sign-in closed (root mode, file unusable); Sierra; file lookup; cookie.
    The file is asked after Sierra so the page never tells a stranger who is on the list.
    """
    groups_file = get_groups_file(datasette)
    if request.method != "POST":  # Datasette lets another site send HEAD and OPTIONS: never count those as attempts
        closed = _closed(datasette, groups_file.view())
        return await _page(datasette, request, closed[0] if closed else None)

    # POST - handle login
    form = await request.post_vars()
    sierra_login = form.get("username", "").strip()
    password = form.get("password", "")  # never trimmed or altered

    sign_in_log = get_sign_in_log(datasette)
    throttle = get_throttle(datasette)
    addr = client_address(datasette, request)

    if throttle.blocked(sierra_login, addr):
        sign_in_log.record(sierra_login or "(empty)", "login_throttled", "address=" + addr)
        return await _page(
            datasette, request, "Too many failed sign-in attempts; try again in 15 minutes", status=429
        )

    if not sierra_login or not password:
        throttle.record_failure(sierra_login, addr)
        sign_in_log.record(sierra_login or "(empty)", "login_failure", "Missing credentials")
        return await _page(datasette, request, "Username and password are required", status=400)

    closed = _closed(datasette, groups_file.view())
    if closed:
        sign_in_log.record(sierra_login, "login_closed", closed[1])
        return await _page(datasette, request, closed[0], status=503)

    sierra = get_sierra_client(datasette)
    if not sierra:
        return await _page(datasette, request, "Sierra API not configured", status=500)

    try:
        response = await sierra.async_request(
            "POST",
            "users/validate",
            json={"username": sierra_login, "password": password},
        )
    except Exception as e:
        sign_in_log.record(sierra_login, "login_failure", f"Sierra API error: {type(e).__name__}")
        return await _page(datasette, request, "Authentication service unavailable", status=503)

    if response.status_code != 204:
        sierra_detail = f"sierra_status={response.status_code}"
        try:
            code = response.json().get("code")
        except Exception:
            code = None
        if isinstance(code, int):
            sierra_detail += f" code={code}"
        throttle.record_failure(sierra_login, addr)
        sign_in_log.record(sierra_login, "login_failure", f"Invalid credentials ({sierra_detail})")
        return await _page(datasette, request, WORDS_WRONG, status=401)

    s = settings.load(datasette)
    # Look again: the file may have changed while Sierra was answering.
    view = groups_file.view()
    closed = _closed(datasette, view)
    if closed:
        sign_in_log.record(sierra_login, "login_closed", closed[1])
        return await _page(datasette, request, closed[0], status=503)
    groups = view.groups_for(s.system, sierra_login)
    if groups is None:
        sign_in_log.record(sierra_login, "login_refused", "not on the staff list")
        return await _page(datasette, request, WORDS_REFUSED, status=403)

    sign_in_log.record(sierra_login, "login_success")

    # SIERRA_AUTH_LOGIN_REDIRECT is a path relative to base_url
    redirect_url = datasette.urls.path(os.environ.get("SIERRA_AUTH_LOGIN_REDIRECT", "/"))
    response = Response.redirect(redirect_url)
    response.set_cookie(
        COOKIE_NAME,
        datasette.sign(
            # staff: whether the person holds it now; kept only by them while the file is unusable.
            {
                "id": sierra_login,
                "ts": time.time(),
                "env": s.environment,
                "system": s.system,
                "staff": "staff" in groups,
            },
            COOKIE_NAMESPACE,
        ),
        max_age=COOKIE_MAX_AGE,
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return response


async def logout(datasette, request):
    """GET shows a page with a button; only its POST clears the cookie, as Datasette's own /-/logout does.

    A plain GET would let any other site sign a person out. Datasette refuses a cross-site POST.
    """
    if request.method != "POST":
        # A cookie can be nobody for now (root mode, off the staff list) and work again later: let it be cleared.
        if not request.actor and COOKIE_NAME not in request.cookies:
            return Response.redirect(datasette.urls.path("/"))
        return Response.html(await datasette.render_template("sierra_auth_logout.html", request=request))

    response = Response.redirect(datasette.urls.path("/"))
    # The same attributes as sign-in: a browser ignores this for a `__Host-` or `__Secure-` name unless it is Secure.
    response.set_cookie(COOKIE_NAME, "", expires=0, max_age=0, httponly=True, secure=True, samesite="lax")

    # Log the logout if we can identify the user
    cookie = request.cookies.get(COOKIE_NAME)
    if cookie:
        try:
            payload = datasette.unsign(cookie, COOKIE_NAMESPACE)
            sierra_login = payload.get("id")
            if sierra_login:
                sign_in_log = get_sign_in_log(datasette)
                sign_in_log.record(sierra_login, "logout")
        except Exception:
            pass

    return response

