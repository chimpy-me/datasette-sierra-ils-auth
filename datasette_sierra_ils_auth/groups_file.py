"""Reader for the staff-groups file (contract 1.0.0).

The lake writes the file; this module checks it, caches the checked result and
answers who holds which groups. It does not import the lake's code: the rules
in check() are a second implementation, tested against the lake's shared
examples (contract/staff-groups-1.0.0.examples.json).

Parsing and checking are cached on the file's identity. Age and ended grants
depend on the clock, so they are worked out from `now` on every call.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from functools import lru_cache
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from jsonschema import Draft202012Validator, FormatChecker

CONTRACT_DIR = Path(__file__).parent / "contract"
VERSION = "1.0.0"
STALE_AFTER = timedelta(days=3)
FUTURE_TOLERANCE = timedelta(hours=1)
_NOT_IN_HASH = ("built_at", "checked_at", "source_as_of", "content_sha256")

_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# jsonschema ignores "format" unless a checker is passed, and its date-time
# check needs an optional package. Check both as real values, as the lake does.
_FORMATS = FormatChecker(formats=())


@_FORMATS.checks("date-time")
def _is_time(value: object) -> bool:
    if not isinstance(value, str) or not _TIME.match(value):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


@_FORMATS.checks("date")
def _is_date(value: object) -> bool:
    if not isinstance(value, str) or not _DATE.match(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@lru_cache(maxsize=None)
def released_digests() -> dict[str, str]:
    text = (CONTRACT_DIR / "RELEASED.sha256").read_text()
    return dict(line.split() for line in text.splitlines() if line.strip() and not line.startswith("#"))


@lru_cache(maxsize=None)
def _schema(version: str) -> dict:
    if version not in released_digests():
        raise KeyError(version)
    return json.loads((CONTRACT_DIR / f"staff-groups-{version}.schema.json").read_bytes())


def _sorted_for_hash(body: dict) -> dict:
    out = dict(body)
    principals = out.get("principals")
    if isinstance(principals, list):
        fixed = []
        for p in sorted(principals, key=lambda p: str(p.get("account", "")) if isinstance(p, dict) else ""):
            if isinstance(p, dict):
                p = dict(p)
                if isinstance(p.get("identities"), list):
                    p["identities"] = sorted(
                        p["identities"],
                        key=lambda i: (str(i.get("system", "")), str(i.get("name", "")))
                        if isinstance(i, dict)
                        else ("", ""),
                    )
                if isinstance(p.get("groups"), list):
                    p["groups"] = sorted(p["groups"], key=lambda g: str(g.get("group", "")) if isinstance(g, dict) else "")
            fixed.append(p)
        out["principals"] = fixed
    return out


def content_hash(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k not in _NOT_IN_HASH}
    text = json.dumps(_sorted_for_hash(body), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check(doc: Any) -> list[str]:
    """Violations of the contract; an empty list means valid. Never raises."""
    if not isinstance(doc, dict):
        return [f"document is not an object (got {type(doc).__name__})"]
    version = doc.get("version")
    try:
        schema = _schema(version if isinstance(version, str) else VERSION)
    except (KeyError, OSError):
        return [f"unknown version {version!r}"]
    out: list[str] = []
    validator = Draft202012Validator(schema, format_checker=_FORMATS)
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path))):
        where = "/".join(str(p) for p in err.absolute_path) or "(document)"
        out.append(f"{where}: {err.message}")
    if out:
        return out
    return _rules(doc)


def _rules(doc: dict) -> list[str]:
    out: list[str] = []
    declared = set(doc["groups"])
    seen_accounts: set[str] = set()
    seen_identities: set[tuple[str, str]] = set()
    for p in doc["principals"]:
        acct = p["account"]
        if acct in seen_accounts:
            out.append(f"account {acct}: appears in two principals")
        seen_accounts.add(acct)
        for ident in p["identities"]:
            k = (ident["system"], ident["name"])
            if k in seen_identities:
                out.append(f"identity {k[0]}/{k[1]}: appears more than once")
            seen_identities.add(k)
        listed: set[str] = set()
        for g in p["groups"]:
            name = g["group"]
            if name in listed:
                out.append(f"account {acct}: group {name!r} is listed twice")
            listed.add(name)
            if name not in declared:
                out.append(f"account {acct}: group {name!r} is not declared in groups")
            elif g["sign_in_window_days"] > doc["groups"][name]["sign_in_window_days"]:
                out.append(f"account {acct}: group {name!r} sign_in_window_days is longer than declared")
    try:
        digest = content_hash(doc)
    except (TypeError, ValueError) as e:
        out.append(f"content_sha256: the content cannot be hashed ({e})")
    else:
        if doc["content_sha256"] != digest:
            out.append("content_sha256: does not match the content")
    if doc["contract_sha256"] != released_digests().get(doc["version"]):
        out.append(f"contract_sha256: not the digest pinned for version {doc['version']}")
    return out


class FileState(Enum):
    GOOD = "good"
    STALE = "stale"
    UNUSABLE = "unusable"


@dataclass(frozen=True)
class _Parsed:
    """The cached outcome of reading and checking one version of the file."""

    unusable_reason: str | None
    checked_at: datetime | None = None
    # (system, name) -> [(group, ends_on or None)]
    index: dict[tuple[str, str], list[tuple[str, date | None]]] = field(default_factory=dict)


class GroupsView:
    """The file as seen at one moment. Immutable once built."""

    def __init__(self, parsed: _Parsed, now: datetime):
        self._index = parsed.index
        self._today = now.astimezone(timezone.utc).date()
        if parsed.unusable_reason is not None:
            self.state, self.reason = FileState.UNUSABLE, parsed.unusable_reason
            return
        age = now - parsed.checked_at
        if age > STALE_AFTER:
            self.state, self.reason = FileState.STALE, "file is older than three days"
        elif -age > FUTURE_TOLERANCE:
            self.state, self.reason = FileState.STALE, "file claims to be from the future"
        else:
            self.state, self.reason = FileState.GOOD, "ok"

    def groups_for(self, system: str, name: str) -> list[str] | None:
        if self.state is FileState.UNUSABLE:
            return None
        entries = self._index.get((system, name))
        if entries is None:
            return None
        live = sorted({g for g, ends_on in entries if ends_on is None or ends_on >= self._today})
        if self.state is FileState.STALE:
            return ["staff"] if "staff" in live else []
        return live


def _unusable(reason: str) -> _Parsed:
    return _Parsed(unusable_reason=reason)


def _parse(raw: bytes, environment: str) -> _Parsed:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except ValueError:  # includes UnicodeDecodeError and JSONDecodeError
        return _unusable("not readable JSON")
    except RecursionError:  # nested too deep to decode
        return _unusable("nested too deeply to read")
    if not isinstance(doc, dict):
        return _unusable("not a JSON object")
    try:
        violations = check(doc)
    except RecursionError:  # nested too deep to check
        return _unusable("nested too deeply to check")
    if violations:
        return _unusable(f"fails the contract ({len(violations)} violations)")
    if doc["environment"] != environment:
        return _unusable("file is for another environment")
    index: dict[tuple[str, str], list[tuple[str, date | None]]] = {}
    for p in doc["principals"]:
        held = [(g["group"], date.fromisoformat(g["ends_on"]) if "ends_on" in g else None) for g in p["groups"]]
        for ident in p["identities"]:
            index[(ident["system"], ident["name"])] = held
    checked_at = datetime.fromisoformat(doc["checked_at"].replace("Z", "+00:00"))
    if checked_at.tzinfo is None:  # unreachable past check(); kept so the clock sum cannot raise
        checked_at = checked_at.replace(tzinfo=timezone.utc)
    return _Parsed(None, checked_at, index)


class GroupsFile:
    """Reads the staff-groups file at `path`, re-reading only when the file changes."""

    def __init__(self, path: Path, environment: str, now: Callable[[], datetime] = utc_now):
        self.path = Path(path)
        self.environment = environment
        self._now = now
        self._lock = threading.Lock()
        self._key: tuple[int, int, int] | None = None
        self._parsed: _Parsed = _unusable("not read yet")

    def view(self) -> GroupsView:
        now = self._now()
        try:
            with open(self.path, "rb") as fh:
                st = os.fstat(fh.fileno())
                key = (st.st_ino, st.st_mtime_ns, st.st_size)
                with self._lock:
                    if key == self._key:
                        return GroupsView(self._parsed, now)
                raw = fh.read()
                parsed = _parse(raw, self.environment)
        except OSError:
            parsed, key = _unusable("file is missing or cannot be read"), None
        with self._lock:
            self._key, self._parsed = key, parsed
        return GroupsView(parsed, now)
