"""Reader for the superusers file (contract staff-superusers 1.0.0), and the actions it opens.

`superuser` runs the software; groups decide data. One file per host, placed by
hand. It is read like the staff-groups file: re-read whenever it changes, and
never kept as a last good copy. A missing, unreadable or invalid file makes
nobody a superuser and never stops a request.
"""

from __future__ import annotations

import json
import os
import threading
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator

SCHEMA_PATH = Path(__file__).parent / "contract" / "staff-superusers-1.0.0.schema.json"

# The only actions a superuser is allowed. Each opens a maintenance page; none
# writes, reads a table, runs SQL or makes a token. A table's `allow` block
# gates viewing only, so a hook allowing every action would let a superuser
# write to and drop gated tables.
SUPERUSER_ACTIONS: tuple[str, ...] = ("permissions-debug", "debug-menu")

_lock = threading.Lock()
# path -> (file identity, the (system, name) pairs it lists)
_cache: dict[Path, tuple[tuple[int, int, int], frozenset[tuple[str, str]]]] = {}


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    return Draft202012Validator(json.loads(SCHEMA_PATH.read_bytes()))


def _parse(raw: bytes) -> frozenset[tuple[str, str]]:
    """The listed (system, name) pairs, trimmed; empty when the file is not valid."""
    try:
        doc = json.loads(raw.decode("utf-8"))
        if not _validator().is_valid(doc):
            return frozenset()
    except (ValueError, RecursionError):  # ValueError includes UnicodeDecodeError and JSONDecodeError
        return frozenset()
    return frozenset((e["system"].strip(), e["name"].strip()) for e in doc["superusers"])


def _listed(path: Path) -> frozenset[tuple[str, str]]:
    try:
        with open(path, "rb") as fh:
            st = os.fstat(fh.fileno())
            key = (st.st_ino, st.st_mtime_ns, st.st_size)
            with _lock:
                cached = _cache.get(path)
                if cached is not None and cached[0] == key:
                    return cached[1]
            listed = _parse(fh.read())
    except OSError:
        with _lock:
            _cache.pop(path, None)
        return frozenset()
    with _lock:
        _cache[path] = (key, listed)
    return listed


def is_superuser(path: Path | None, system: str, name: str) -> bool:
    """True only when the file at `path` is valid and lists (system, name) exactly, case included."""
    if path is None:
        return False
    return (system.strip(), name.strip()) in _listed(Path(path))
