"""A practice product: the built wheel, in a fresh venv, in a real `datasette serve`, over real HTTP.

The server never sees the source tree: it runs from a venv holding only the
wheel and the locked requirements, with a working directory outside the worktree.
Sierra is a stand-in process on a local port. Made-up logins only.
"""

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from .groups_fixture import make_doc, write_doc

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parent.parent
SIERRA_PW = "made-up-pw 1"
BASE = "/practice"

STAND_IN = textwrap.dedent(
    """
    import json, sys
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, body=None):
            data = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            if body is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n)
            if self.path.endswith("/token"):
                return self._send(200, {"access_token": "made-up-token", "expires_in": 3600})
            if self.path.endswith("/users/validate"):
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    body = {}
                if body.get("password") == sys.argv[2]:
                    return self._send(204)
                return self._send(400, {"code": 108})
            return self._send(404, {})

    HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
    """
)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=900, **kw)
    assert r.returncode == 0, f"{cmd} failed:\n{r.stdout}\n{r.stderr}"
    return r


def stop(proc):
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=15)


def http(method, url, *, data=None, cookie=None, origin=None):
    """One request, no redirects followed. Returns (status, headers, body)."""
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    if origin:
        headers["Origin"] = origin
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, r.headers, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


@pytest.fixture(scope="module")
def venv(tmp_path_factory):
    """A fresh venv holding the locked requirements and the built wheel, nothing else."""
    work = tmp_path_factory.mktemp("practice-build")
    out = work / "dist"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    run([sys.executable, "-m", "build", "--wheel", "--outdir", str(out), str(ROOT)], env=env, cwd=work)
    wheels = list(out.glob("datasette_sierra_ils_auth-*.whl"))
    assert len(wheels) == 1, wheels
    v = work / "venv"
    run(["uv", "venv", "-q", "--python", "3.12", str(v)])
    run(["uv", "pip", "install", "-q", "-p", str(v), "--require-hashes", "-r", str(ROOT / "requirements-dev.txt")])
    run(["uv", "pip", "install", "-q", "-p", str(v), "--no-deps", str(wheels[0])])
    return v


def make_practice(root: Path, *, allow_sql_false=True) -> dict:
    """The practice product's files: database, groups file, config. Returns their paths."""
    root.mkdir(parents=True, exist_ok=True)
    db = root / "ground.db"
    con = sqlite3.connect(db)
    con.execute("create table patrons (id integer primary key, note text)")
    con.execute("insert into patrons (note) values ('made-up row')")
    con.execute("create table open_list (id integer primary key, note text)")
    con.execute("insert into open_list (note) values ('made-up row')")
    con.commit()
    con.close()
    groups = root / "staff-groups.json"
    write_doc(groups, make_doc())
    ground = {"tables": {"patrons": {"allow": {"groups": "patron-data"}}}}
    if allow_sql_false:
        ground["allow_sql"] = False
    config = {
        "plugins": {
            "datasette-sierra-ils-auth": {"groups_path": str(groups), "environment": "dev"},
        },
        "databases": {"ground": ground},
    }
    cfg = root / "datasette.json"
    cfg.write_text(json.dumps(config))
    return {"db": db, "groups": groups, "config": cfg, "auth_db": root / "auth.db"}


def serve_cmd(venv: Path, files: dict, port: int):
    return [
        str(venv / "bin" / "datasette"), "serve", str(files["db"]),
        "--config", str(files["config"]),
        "--setting", "allow_signed_tokens", "off",
        "--setting", "default_allow_download", "off",
        "--setting", "base_url", BASE + "/",
        "--host", "127.0.0.1", "--port", str(port),
    ]


def server_env(files, sierra_port):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SIERRA_", "PYTHON", "VIRTUAL_ENV"))}
    env.update(
        SIERRA_API_BASE=f"http://127.0.0.1:{sierra_port}/v6/",
        SIERRA_CLIENT_KEY="made-up-key",
        SIERRA_CLIENT_SECRET="made-up-secret",
        SIERRA_AUTH_DB_PATH=str(files["auth_db"]),
        DATASETTE_SECRET="made-up-secret-for-the-practice-product",
        PYTHONDONTWRITEBYTECODE="1",
    )
    return env


class Practice:
    """A running practice product; stopped by handle."""

    def __init__(self, venv, files, tmp_path, extra=()):
        self.venv, self.files, self.tmp_path, self.extra = venv, files, tmp_path, list(extra)
        self.stand_in = self.server = self.logf = None
        self.sierra_port = free_port()
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.log = tmp_path / "server.log"

    def start(self):
        self.stand_in = subprocess.Popen(
            [sys.executable, "-c", STAND_IN, str(self.sierra_port), SIERRA_PW],
            cwd=self.tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.logf = open(self.log, "w")
        self.server = subprocess.Popen(
            serve_cmd(self.venv, self.files, self.port) + self.extra,
            cwd=self.tmp_path, env=server_env(self.files, self.sierra_port),
            stdout=self.logf, stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 90
        while time.time() < deadline:
            assert self.server.poll() is None, self.log.read_text()
            try:
                if http("GET", f"{self.url}{BASE}/")[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.3)
        raise AssertionError("server did not answer 200:\n" + self.log.read_text())

    def stop(self):
        try:
            stop(self.server)
        finally:
            try:
                stop(self.stand_in)
            finally:
                if self.logf:
                    self.logf.close()

    def status(self, path, cookie=None):
        return http("GET", f"{self.url}{BASE}{path}", cookie=cookie)[0]

    def sign_in(self, login, password=SIERRA_PW):
        """Post the real form. Returns (status, cookie header value or None)."""
        status, headers, _ = http(
            "POST", f"{self.url}{BASE}/-/sierra-auth/login",
            data={"username": login, "password": password}, origin=self.url,
        )
        for value in headers.get_all("Set-Cookie") or []:
            if value.startswith("ds_sierra_auth="):
                return status, value.split(";", 1)[0]
        return status, None


def test_practice_product(venv, tmp_path):
    files = make_practice(tmp_path / "files")
    work = tmp_path / "run"
    work.mkdir()
    p = Practice(venv, files, work)
    try:
        p.start()

        # The server runs the wheel from the fresh venv, not the source tree.
        status, _, body = http("GET", f"{p.url}{BASE}/-/plugins.json")
        assert status == 200
        plugin = next(x for x in json.loads(body) if x["name"] == "datasette-sierra-ils-auth")
        assert plugin["version"] == "1.0.0a1"
        where = run(
            [str(venv / "bin" / "python"), "-I", "-c", "import datasette_sierra_ils_auth as m; print(m.__file__)"],
            cwd=work,
        ).stdout.strip()
        assert Path(where).resolve().is_relative_to(venv.resolve())
        assert not Path(where).resolve().is_relative_to(ROOT)

        # Over the real form.
        observed = {}
        cookies = {}
        for login in ("xmember", "xstaff", "xghost"):
            sign_in_status, cookie = p.sign_in(login)
            cookies[login] = cookie
            observed[login] = (sign_in_status, p.status("/ground/patrons", cookie), p.status("/ground/open_list", cookie))
        observed["signed out"] = (None, p.status("/ground/patrons"), p.status("/ground/open_list"))

        assert observed["xmember"] == (302, 200, 200)
        assert observed["xstaff"] == (302, 403, 200)
        assert observed["xghost"] == (403, 403, 200)
        assert cookies["xghost"] is None
        assert observed["signed out"] == (None, 403, 200)
        # A wrong password is refused by Sierra and gives no cookie.
        wrong_status, wrong_cookie = p.sign_in("xmember", "not-the-password")
        assert wrong_status == 401 and wrong_cookie is None

        # The groups file changes: the same cookie loses the table, with no restart.
        before = p.status("/ground/patrons", cookies["xmember"])
        assert before == 200
        doc = make_doc()
        for principal in doc["principals"]:
            name = principal["identities"][0]["name"]
            if name == "xmember":
                principal["groups"] = [g for g in principal["groups"] if g["group"] != "patron-data"]
            if name == "xstaff":
                principal["groups"].append({"group": "patron-data", "via": "grant", "sign_in_window_days": 30})
        write_doc(files["groups"], doc)  # atomic: a temp file, then a rename
        deadline = time.time() + 30
        after = before
        while time.time() < deadline and after != 403:
            time.sleep(0.5)
            after = p.status("/ground/patrons", cookies["xmember"])
        assert after == 403
        assert p.status("/ground/open_list", cookies["xmember"]) == 200
        # The 403 is from a good read of the new file, not from an unusable one:
        # the actor now holds staff but not patron-data.
        _, _, body = http("GET", f"{p.url}{BASE}/-/actor.json", cookie=cookies["xmember"])
        actor = json.loads(body)["actor"]
        assert actor["id"] == "xmember"
        assert "staff" in actor["groups"] and "patron-data" not in actor["groups"]
        # An unusable file would also give 403 (everyone falls back to staff). Only a good read of the
        # new file lets xstaff in, because the same new file grants xstaff patron-data.
        assert p.status("/ground/patrons", cookies["xstaff"]) == 200
    finally:
        p.stop()


def test_start_without_allow_sql_false_exits_with_the_guard(venv, tmp_path):
    files = make_practice(tmp_path / "files", allow_sql_false=False)
    work = tmp_path / "run"
    work.mkdir()
    port = free_port()
    proc = subprocess.Popen(
        serve_cmd(venv, files, port), cwd=work, env=server_env(files, free_port()),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        out, _ = proc.communicate(timeout=90)
    except subprocess.TimeoutExpired:
        stop(proc)
        raise
    finally:
        stop(proc)
    assert proc.returncode != 0
    assert "gates a table (allow or permissions) but leaves free-form SQL on" in out
    assert "allow_sql: false" in out


def test_root_mode_signs_nobody_in(venv, tmp_path):
    """`serve --root` switches root mode on after the startup hooks, so only a real server can show this.

    The login is named `root`, the one name Datasette gives every permission in root mode.
    First without --root, where it is an ordinary person in the file; then the same cookie with it.
    """
    files = make_practice(tmp_path / "files")
    doc = make_doc()
    member = next(p for p in doc["principals"] if p["identities"][0]["name"] == "xmember")
    member["identities"][0]["name"] = "root"
    write_doc(files["groups"], doc)

    def seen(p, cookie):
        actor = json.loads(http("GET", f"{p.url}{BASE}/-/actor.json", cookie=cookie)[2])["actor"]
        return (actor and actor["id"], p.status("/ground/patrons", cookie), p.status("/-/permissions", cookie))

    (tmp_path / "plain").mkdir()
    p = Practice(venv, files, tmp_path / "plain")
    try:
        p.start()
        assert "/-/auth-token?token=" not in p.log.read_text()
        status, cookie = p.sign_in("root")
        assert status == 302 and cookie is not None
        assert seen(p, cookie) == ("root", 200, 403)
    finally:
        p.stop()

    (tmp_path / "root").mkdir()
    p = Practice(venv, files, tmp_path / "root", ["--root"])
    try:
        p.start()
        link = next(w for w in p.log.read_text().split() if "/-/auth-token?token=" in w)  # root mode is on
        assert seen(p, cookie) == (None, 403, 403)
        assert p.status("/ground/open_list", cookie) == 200
        # Sign-in says it is closed, and gives no cookie.
        assert p.sign_in("root") == (503, None)
        # The link Datasette prints gives its own cookie, which signs nobody in here.
        status, headers, _ = http("GET", link)
        ds_actor = next(v.split(";", 1)[0] for v in headers.get_all("Set-Cookie") if v.startswith("ds_actor="))
        assert status == 302
        assert seen(p, ds_actor) == (None, 403, 403)
        assert seen(p, f"{cookie}; {ds_actor}") == (None, 403, 403)
    finally:
        p.stop()
