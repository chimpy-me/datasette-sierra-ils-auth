# datasette-sierra-ils-auth

[![PyPI](https://img.shields.io/pypi/v/datasette-sierra-ils-auth.svg)](https://pypi.org/project/datasette-sierra-ils-auth/)
[![Changelog](https://img.shields.io/github/v/release/chimpy-me/datasette-sierra-ils-auth?include_prereleases&label=changelog)](https://github.com/chimpy-me/datasette-sierra-ils-auth/releases)
[![Tests](https://github.com/chimpy-me/datasette-sierra-ils-auth/actions/workflows/test.yml/badge.svg)](https://github.com/chimpy-me/datasette-sierra-ils-auth/actions/workflows/test.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/chimpy-me/datasette-sierra-ils-auth/blob/main/LICENSE)

A Datasette plugin that signs library staff in with their Sierra login and
password, and gives each person the access groups a separate file says they hold.

This version is 1.0.0a1. It needs `datasette==1.0a48` exactly and no other
Datasette version. (The 0.3 releases are for older Datasette; see "Moving from
0.3".)

## What it does

- A person signs in at `/-/sierra-auth/login` with a Sierra login and password.
  The add-on asks Sierra whether the password is right, and stores no password.
- A separate file, the staff-groups file, lists who may sign in and which groups
  each person holds. The add-on does not decide that. It reads the file.
- A person who is not in the file is refused, even with a correct password.
- A signed cookie, set Secure, HttpOnly and SameSite=lax, keeps the person signed in for 24 hours. It holds the login,
  the time of sign-in, the `environment`, the `system`, and whether the person held `staff` at sign-in. A cookie made
  for another `environment` or another `system` signs nobody in. The groups are read
  from the file again on every request, so a change in the file shows up at once. Because the cookie is Secure, over plain
  http on any host other than localhost the browser will not send it and sign-in
  will not stick: serve the product over https.
- A table, database or query can be limited to a group with Datasette's own
  `allow` blocks (see "Set up a product with a gated table").
- A few people on each host can be named `superuser`. That opens two maintenance
  pages and nothing else.
- A person signs out at `/-/sierra-auth/logout`, with a button. Opening the address
  alone signs nobody out, so another site cannot do it for them. Somebody who is not
  signed in but whose browser still holds an earlier sign-in (they left the staff
  list, say) sees the button too, so they can remove it.
- Every sign-in event is written to a small log database.

Datasette's own cookie plugin is switched off by this add-on. So `ds_actor`
cookies and signed API tokens do not sign anyone in. The add-on's cookie is the
only way in, unless another installed plugin signs people in itself.

If the product is started with `--root`, this add-on signs nobody in and the
sign-in page says it is closed. Starting again without `--root` opens it; a cookie
from before still works then, until it runs out, if `DATASETTE_SECRET` is set and
has not changed (see "Configuration and secrets"). If another plugin signs somebody
in as `root` while `--root` is on, Datasette gives that person every permission.

## Install

1.0.0a1 is a pre-release and has not been published yet; the owner publishes it.
Once it is, install it in the same environment as Datasette (the add-on pulls in
the exact Datasette it pins):

```bash
datasette install datasette-sierra-ils-auth==1.0.0a1
```

or, with pip:

```bash
pip install --pre datasette-sierra-ils-auth
```

`--pre` is for pip only; `datasette install` does not have it. Without the version
number (or `--pre`, with pip), you get the latest 0.3 release, which is for older
Datasette.

## How to set a product up

A "product" here is one Datasette site that uses the add-on.

1. Get the staff-groups file onto the host. The lake writes it; how it gets
   there is outside this add-on. Its format is in
   `datasette_sierra_ils_auth/contract/` and in the lake's contract page.
2. Set the three Sierra environment variables (see "Environment variables").
   The Sierra API key needs the Users Write role to check passwords.
3. Add the plugin's settings to the product's `datasette.yaml`. A small made-up
   file to start from is `examples/datasette.yml` in the repository; it sets
   `groups_path` and `environment`, the two required settings.

4. Start Datasette with signed tokens and database downloads off:

   ```bash
   datasette serve ground.db --config datasette.yaml \
     --setting allow_signed_tokens off --setting default_allow_download off
   ```

   Downloads must be off once anything is gated; with nothing gated you may
   leave them on.

5. If you gate any table, also do the steps under "Set up a product with a
   gated table". Datasette will not start until you have.
6. Put no literal secret in `datasette.yaml`. See "Configuration and secrets".

### Set up a product with a gated table

A gated table is readable only by people in a named group. This configuration
gates the table `patrons` to the group `patron-data` and turns free-form SQL off
for its database:

```yaml
plugins:
  datasette-sierra-ils-auth:
    groups_path: /srv/data/staff-groups.json
    environment: prod
databases:
  ground:
    allow_sql: false
    tables:
      patrons:
        allow:
          groups: patron-data
```

Start it with `--setting allow_signed_tokens off --setting default_allow_download off`,
and without `--crossdb` or `--root`.

Rules to follow:

- Gate a table with an `allow` block under that database's `tables`, as above.
  A database-level `permissions: {view-database: …}` does not gate its tables:
  they stay open to anyone who knows their address. A `permissions` key must be
  an action's full name (`view-table`, not `vt`); anything else gates nothing.
- Gate on `groups`, never on `id`. A login name can be reused or mistyped; a
  group comes from the file.
- Free-form SQL must be off for that database (`allow_sql: false`). With it on,
  anybody who may run SQL could read the table past its gate. A `permissions`
  entry for `execute-sql` turns it back on, so leave that out.
- Every view in a database with a gated table needs its own `allow` block under
  `tables`. A view is read separately from the tables it uses, and the add-on
  cannot tell which tables a view reads.
- Database downloads must be off (`--setting default_allow_download off`): a
  file attached with `-i` would otherwise be handed out whole, gated rows and all.
- `superuser` does not open a gated table and cannot write.
- Stored ("canned") queries under `queries:` run whatever `allow_sql` says. A
  stored query that reads a gated table hands its rows to whoever may run that
  query. Gate each such query with its own `allow` block, with the same group.
- Group names are matched exactly, case included.

A product's own roles (for example a "reviewer" role with its own action, as
0.3 could give) have no home on 1.0 yet. That is decided when such a
product moves.

### Configuration and secrets

A `superuser` can open Datasette's permission-debug pages. They show more than
you may expect:

- `/-/permissions` lists recent permission checks, including other staff's: who
  was checked against which table, and when.
- `/-/config.json` shows the product's configuration. Keys that look like secrets
  are hidden by their name only. A secret under an ordinary name is shown.

So put no literal secret in a product's configuration. Use environment variables.

Set `DATASETTE_SECRET` to one long random value and keep it. It signs the session
cookie. Without it Datasette makes up a new one at each start, so every restart
signs everyone out. Anyone who has it can make a cookie for any login.

## The settings

These go under `plugins: datasette-sierra-ils-auth:`.

| Setting | Required | What it does |
|---|---|---|
| `groups_path` | Yes | Path to the staff-groups file. |
| `environment` | Yes | `prod` or `dev`. A file for the other environment is refused, and a cookie made in the other environment signs nobody in. |
| `system` | No | Which identity system in the file to match logins against. Default `sierra`. |
| `superusers_path` | No | Path to the superusers file. Without it nobody is a superuser. |
| `trust_forwarded` | No | `true` or `false`, default `false`. See "Sign-in attempt cap". |

Two 0.3 settings are retired and stop startup if set; see "Moving from 0.3".

### Environment variables

| Variable | Required | What it does |
|---|---|---|
| `SIERRA_API_BASE` | Yes | Sierra API base URL, for example `https://your-library.example/iii/sierra-api/v6`. |
| `SIERRA_CLIENT_KEY` | Yes | Sierra API client key. |
| `SIERRA_CLIENT_SECRET` | Yes | Sierra API client secret. |
| `DATASETTE_SECRET` | No, but set it | Datasette's own signing secret. See "Configuration and secrets". |
| `SIERRA_AUTH_DB_PATH` | No | Path to the sign-in log database. Default `./sierra_auth.db`. It must be the log's own file, never a database Datasette serves. |
| `SIERRA_AUTH_COOKIE_NAME` | No | Session cookie name. Default `ds_sierra_auth`. |
| `SIERRA_AUTH_COOKIE_MAX_AGE` | No | Cookie life in seconds, a whole number from 1 to `86400` (24 hours, the default). |
| `SIERRA_AUTH_LOGIN_REDIRECT` | No | Where to go after signing in, as a path under `base_url`. Default `/`. |

`SIERRA_AUTH_ADMIN_PASSWORD` is retired. If it is set, startup stops.

If the three Sierra variables are not all set, no one can sign in.

## The startup guards

Datasette will not start, and the message names what to change, unless all of
these hold. They are checked in this order. None of the messages prints a
setting's value.

1. `groups_path` and `environment` are set (`groups_path` not blank), and
   `environment` is `prod` or `dev`. When set, `system` and `superusers_path`
   must be non-empty text, and `trust_forwarded` must be true or false.
2. No retired 0.3 setting is present (listed in "Moving from 0.3"), and the
   variable `SIERRA_AUTH_ADMIN_PASSWORD` is not set.
3. The Datasette setting `allow_signed_tokens` is off
   (`--setting allow_signed_tokens off`).
4. Datasette's root mode is off. With it on, any person whose login is `root`
   would get every permission. (This catches a program that turns it on before
   startup. `datasette serve --root` is different: see the note below the list.)
5. `SIERRA_AUTH_COOKIE_MAX_AGE`, when set, is a whole number from 1 to 86400.
6. The sign-in log file (`SIERRA_AUTH_DB_PATH`, or `./sierra_auth.db`) is not
   also attached as a database. If it were, anyone could read it.
7. Every gate names something that is there: a database named under
   `databases` with an `allow` or `permissions` key (on it or on a table in it)
   is attached; a table gated under `tables` is a table or view in that
   database, with the same name, case included; and every key in a
   `permissions` block is a Datasette action's full name.
8. Free-form SQL is off for every attached database that has a gated table. A
   database counts as having a gated table when a table in it has an `allow` or
   a `permissions` key, when a `permissions` block on it names `view-table`, or
   when the top of the configuration has an `allow` block or a `permissions`
   block naming `view-table` (that makes every attached database count, named
   under `databases` or not). "Off" means one of: the database says
   `allow_sql: false` itself; or it has no `allow_sql` key and no `permissions`
   entry for `execute-sql`, and the top level says `allow_sql: false` or the
   setting `default_allow_sql` is off. A database that says `allow_sql: true`
   (or an allow block) fails, even when the top level says false. A
   `permissions` entry for `execute-sql` on a table in it fails whatever its
   value, unless that value is `false`.
9. `--crossdb` is not used when anything is gated (an `allow` or `permissions`
   key at the top, on a database, or on a table). Cross-database queries would
   read a gated table past its database's `allow_sql`.
10. When anything is gated, database downloads are off (`--setting
    default_allow_download off`) and no `permissions` block names
    `view-database-download`.
11. In every database counted in guard 8, each view has its own `allow` block
    (or a `permissions` block naming `view-table`) under `tables`. The one
    exception: no table in the database has a gate of its own, and an `allow`
    block at the top or on the database covers everything in it.

`datasette serve --root` turns root mode on after these checks, so it does start.
The add-on then treats everyone as signed out and closes sign-in (see "What it does").

Startup also opens the sign-in log database (see "Moving from 0.3" for what that
does to an old file). If it cannot, or if the file has the old user and role
tables but does not say it is a 0.3 sign-in log, startup stops and the file is
not changed.

## The staff-groups file

The lake writes it. The add-on re-reads it whenever it changes and keeps no
earlier copy. At any moment it is in one of three states:

| State | When | What a person sees |
|---|---|---|
| GOOD | It reads, passes every check, is for this `environment`, and `checked_at` is no more than three days old. | Each person gets the groups the file gives them. A grant stops on the day after its `ends_on`. |
| STALE | It is good but `checked_at` is more than three days old (or more than an hour in the future). | A notice: "The staff list is out of date, so only basic staff access is on for now." People in the file keep `staff` only, and only if the file gives them `staff`. |
| UNUSABLE | Missing, unreadable, not valid, or for the other environment. | New sign-ins are closed ("Sign-in is closed for now because the staff list is missing or cannot be used."). A person already signed in keeps `staff`, and nothing higher, only if they held `staff` when they signed in (the cookie records it); anyone else stays signed in with no group. Both see a notice. |

### What a person is told when sign-in fails

The order of checks in a sign-in is: the failed-attempt cap; empty fields; the
product was started with `--root`; the file is UNUSABLE; Sierra checks the
password; the file lookup. The file is asked after Sierra, so the page never
tells a stranger who is on the list.

| Case | Words | Status |
|---|---|---|
| Wrong login or password | "That login or password is not right. Capital letters matter in both." | 401 |
| Right password, not in the file | "Your password is right, but this login is not on the staff list for this site. If it should be, ask the ILS team." | 403 |
| File unusable | "Sign-in is closed for now because the staff list is missing or cannot be used." | 503 |
| Started with `--root` | "Sign-in is closed for now because this site is running in a maintenance mode. Please tell the ILS team." | 503 |
| Login or password left empty | "Username and password are required" | 400 |
| Sierra did not answer | "Authentication service unavailable" | 503 |
| The Sierra variables are not set | "Sierra API not configured" | 500 |

A signed-in person who opens a page they may not see gets a page saying "You are
signed in as (login), but this page needs access your login does not have."
(Not for `.csv`, `.tsv` or JSON addresses, which get Datasette's own answer.)

## The superusers file

Named by `superusers_path`. It is a short JSON file, placed by hand on each host
by the owner of the host: one file per host, and nothing writes it. Example:

```json
{
  "contract": "staff-superusers",
  "version": "1.0.0",
  "superusers": [
    {"system": "sierra", "name": "xsuper", "reason": "looks after the software"}
  ]
}
```

The schema is `datasette_sierra_ils_auth/contract/staff-superusers-1.0.0.schema.json`.

- A person is a superuser only when the staff-groups file is GOOD, the person is
  in it, and the superusers file is valid and lists them. Names match exactly,
  case included, after trimming spaces.
- The file is re-read when it changes. A missing or invalid file makes nobody a
  superuser. It never stops a request.
- A superuser gets `roles: ["superuser"]` and may open two pages: the
  permission-debug pages (`permissions-debug`) and the debug menu (`debug-menu`).
  Nothing else. A superuser does not open a gated table and cannot write.
  See "Configuration and secrets" for what those pages show.

## The sign-in log

One table, `auth_log`, in the database at `SIERRA_AUTH_DB_PATH`. It records
`login_success`, `login_failure`, `login_refused` (right password, not on the
list), `login_closed` (file unusable, or started with `--root`), `login_throttled` and `logout`, with the
login and a short detail. Never a password. The log decides nothing.

For a Sierra answer other than 204, the detail has `sierra_status=<status>` and,
when the body has one, `code=<n>`.

### Sign-in attempt cap

After 5 failed sign-ins within 15 minutes, further attempts for that username
(case-insensitive) or from that address get a 429 ("Too many failed sign-in
attempts; try again in 15 minutes") and nothing is sent to Sierra. Failures are
missing credentials, a wrong password and any non-204 Sierra answer. A successful
sign-in neither counts nor resets the count. The counter is in memory, one per
Datasette process, and starts empty on restart.

The address is the socket peer by default. Set `trust_forwarded: true` only when
Datasette sits behind exactly one reverse proxy that appends the client address
(for example `tailscale serve` or Caddy): the address is then the last
`X-Forwarded-For` entry, since earlier entries are whatever the client sent.
Without a proxy, leave it off.

### Links honour `base_url`

Every redirect and link goes through `datasette.urls.path()`, so it works under
a prefix (`--setting base_url /alt-review/`). `SIERRA_AUTH_LOGIN_REDIRECT` is a
path relative to `base_url`.

## Keeping the log database (Docker/Podman)

To keep the log across container restarts, mount a volume and point
`SIERRA_AUTH_DB_PATH` at it:

```yaml
services:
  datasette:
    image: your-datasette-image
    environment:
      - SIERRA_API_BASE=${SIERRA_API_BASE}
      - SIERRA_CLIENT_KEY=${SIERRA_CLIENT_KEY}
      - SIERRA_CLIENT_SECRET=${SIERRA_CLIENT_SECRET}
      - SIERRA_AUTH_DB_PATH=/data/sierra_auth.db
    volumes:
      - auth_data:/data

volumes:
  auth_data:
```

## Moving from 0.3

Read this before the first 1.0 start.

- Copy the old database file aside first. The upgrade at startup deletes its
  user and role tables, then scrubs the old bytes. After that the copy is the
  only record of them.
- Retired settings: `default_role` and `seed_roles`. Startup stops if either is
  set. Also retired: the variable `SIERRA_AUTH_ADMIN_PASSWORD` (the built-in
  admin account is gone).
- `GET /-/sierra-auth/logout` now shows a button. A link to it still works, but a
  script that signed out by opening it must send a POST.
- The actor's name is under `display`, the key Datasette looks for, not `display_name`.
  Change any stored query that uses `:_actor_display_name`, and any `allow` block on `display_name`.
- Retired pages: the admin pages for users and roles. Who may do what now comes
  from the staff-groups file.
- New required settings: `groups_path` and `environment`.
- Everyone signs in again. The cookie format changed, so 0.3 cookies sign nobody in.
- A product's own roles have no home on 1.0 yet.
- API tokens do not work, and with `--root` nobody is signed in (see "What it does").
- The upgrade runs at startup. In a file whose version row says 1 or 2, it drops the old user, role and permission tables
  (these held password hashes), vacuums the file so freed pages are zeroed, and
  empties the write-ahead log, then marks the database version 3. If anything
  fails it stops with a message and tries again at the next start. What it
  cannot reach: a journal file deleted before the upgrade (the disk may still hold
  its blocks), any backup or copy of the database taken earlier, and the
  temporary files that `VACUUM` itself uses.
- Old backups of a 0.3 database still hold its password hashes. Keep them as
  carefully as before, or destroy them.
- Going back to 0.3 needs a fresh database file. Do not point 0.3 at the
  upgraded file.

## Development

```bash
git clone https://github.com/chimpy-me/datasette-sierra-ils-auth
cd datasette-sierra-ils-auth
uv venv --python 3.12 .venv
uv pip install -p .venv --require-hashes -r requirements-dev.txt
uv pip install -p .venv --no-deps -e .
.venv/bin/python -m pytest -q
```

`requirements-dev.txt` is the hashed lock. All logins in tests and examples are
made up.

## Changelog

### 1.0.0a1

- Ported to Datasette 1.0a48, pinned exactly.
- Groups come from the staff-groups file, read on every request. Local users,
  roles, the admin pages and the built-in admin account are gone.
- A superusers file and the `superuser` role for two maintenance pages.
- Eleven startup guards.
- Signing out takes a button press (a POST), not just opening the address.
- Only a submitted sign-in form counts towards the attempt cap. Before, another
  site's HEAD or OPTIONS requests could use up a visitor's attempts.
- The sign-in log database is upgraded to version 3 at startup.

### 0.3.1 and earlier

For Datasette before 1.0. See the releases page for 0.3.x.

## License

MIT License
