# datasette-sierra-ils-auth: notes for AI agents

A Datasette 1.0a48 plugin. Staff sign in with their Sierra login and password;
their access groups come from a staff-groups file the lake writes. The README
is the reference for settings, guards and files. This file holds only the
layout and the rules that outlast any one sprint.

## Layout

```
datasette_sierra_ils_auth/
  __init__.py        hooks, the session cookie, superuser rule, notices
  settings.py        plugin settings and the startup guards
  views.py           sign-in and sign-out routes
  groups_file.py     reader and checker for the staff-groups file
  superusers.py      reader for the superusers file; SUPERUSER_ACTIONS
  sign_in_log.py     the sign-in log table; upgrade of old databases
  throttle.py        failed sign-in counter (in memory)
  contract/          schema files, RELEASED.sha256, shared examples
  templates/         sierra_auth_login.html, _logout.html, _error.html
tests/               by topic: the groups file, the superusers file, the sign-in
                     log, settings and guards, hooks and the actor, sign-in
                     views and redirects, the cookie, notices, the throttle,
                     and test_practice_product.py (builds the wheel and runs a
                     real server; marked slow)
```

## Rules

- The repository is public. Made-up logins only (xmember, xstaff, xadmin,
  xsuper, xlapsed, xghost, and `root` in the root-mode tests). No real name, host, login or export sample.
- Never push, tag, release or publish without the owner. Creating a GitHub
  release publishes to PyPI.
- Datasette is pinned exactly (`datasette==1.0a48`). The lock,
  `requirements-dev.txt`, is hashed and installed with `--require-hashes`.
- Groups live in the actor's `groups`, never in `roles`. Never gate a table on
  `id`.
- Names match exactly, case included, after trimming spaces at both ends.
- The session cookie (`ds_sierra_auth`, namespace `sierra-auth-2`) holds `id`,
  `ts`, `env`, `system` and `staff` (whether the person held `staff` at
  sign-in). A cookie for another `env` or `system` is nobody. While the groups
  file is unusable, only `staff: true` gives `staff`; anyone else has no group.
- While `datasette.root_enabled` is true, `actor_from_request` returns nobody and
  sign-in is closed. `datasette serve --root` sets it after the startup hooks, so
  no startup guard can do this job: keep both checks.
- A startup guard that needs to look inside a database runs in the startup
  hook, never per request. Prove a leak against real Datasette before guarding
  it, and give each refusal test a twin that starts.
- A test of "nobody" or "refused" sits beside a test, in the same file and with
  the same set-up, that shows somebody let in.
- The last two lines of `__init__.py` (`from datasette.plugins import pm` and
  `pm.set_blocked("datasette.actor_auth_cookie")`) stay the last lines, after
  every hook function. They block Datasette's own cookie plugin so this add-on's
  cookie is the only way to sign in. Importing `pm` can load entry points and
  register this module half-loaded, with no hooks yet; at the very end both
  import orders give every hook.
- `throttle.py` is not changed without the owner.

## Tests

```bash
uv venv -q --python 3.12 .venv && uv pip install -q -p .venv --require-hashes -r requirements-dev.txt && uv pip install -q -p .venv --no-deps -e . && .venv/bin/python -m pytest -q
```

Afterwards `.venv/bin/python -m pytest -q` is enough until the lock changes. Set
`PYTHONDONTWRITEBYTECODE=1`.
