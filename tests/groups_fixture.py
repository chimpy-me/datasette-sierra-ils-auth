"""Builds staff-groups documents for tests. Made-up logins only."""

import copy
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

CONTRACT_DIR = Path(__file__).parent.parent / "datasette_sierra_ils_auth" / "contract"
SCHEMA_SHA256 = hashlib.sha256((CONTRACT_DIR / "staff-groups-1.0.0.schema.json").read_bytes()).hexdigest()


def _stamp(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _body_hash(doc: dict) -> str:
    """The contract's content hash, written out here so the tests do not borrow the code under test."""
    body = {k: v for k, v in doc.items() if k not in ("built_at", "checked_at", "source_as_of", "content_sha256")}
    body["principals"] = sorted(body["principals"], key=lambda p: p["account"])
    for p in body["principals"]:
        p["identities"] = sorted(p["identities"], key=lambda i: (i["system"], i["name"]))
        p["groups"] = sorted(p["groups"], key=lambda g: g["group"])
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def make_doc(**overrides) -> dict:
    doc = {
        "contract": "staff-groups",
        "version": "1.0.0",
        "environment": "dev",
        "built_at": "2026-12-12T17:00:00Z",
        "checked_at": "2026-12-12T17:15:00Z",
        "source_as_of": "2026-12-12T16:45:00Z",
        "content_sha256": "",
        "contract_sha256": SCHEMA_SHA256,
        "groups": {
            "staff": {"sign_in_window_days": 90, "idle_days": 30},
            "patron-data": {"sign_in_window_days": 30},
            "admin": {"sign_in_window_days": 7},
        },
        "principals": [
            {
                "account": "acct-1",
                "branch": "12",
                "identities": [{"system": "sierra", "name": "xmember"}],
                "groups": [
                    {"group": "staff", "via": "rule", "sign_in_window_days": 90},
                    {"group": "patron-data", "via": "grant", "ends_on": "2099-01-01", "sign_in_window_days": 30},
                ],
            },
            {
                "account": "acct-2",
                "branch": "",
                "identities": [{"system": "sierra", "name": "xadmin"}],
                "groups": [
                    {"group": "staff", "via": "rule", "sign_in_window_days": 60},
                    {"group": "admin", "via": "grant", "sign_in_window_days": 7},
                ],
            },
            {
                "account": "acct-3",
                "branch": "12",
                "identities": [{"system": "sierra", "name": "xstaff"}],
                "groups": [{"group": "staff", "via": "rule", "sign_in_window_days": 90}],
            },
            {
                "account": "acct-4",
                "branch": "12",
                "identities": [{"system": "sierra", "name": "xlapsed"}],
                "groups": [
                    {"group": "staff", "via": "rule", "sign_in_window_days": 90},
                    {"group": "patron-data", "via": "grant", "ends_on": "2020-01-01", "sign_in_window_days": 30},
                ],
            },
            {
                "account": "acct-5",
                "branch": "",
                "identities": [{"system": "sierra", "name": "xsuper"}],
                "groups": [{"group": "staff", "via": "rule", "sign_in_window_days": 90}],
            },
        ],
    }
    doc.update(copy.deepcopy(overrides))
    return doc


def write_doc(path: Path, doc: dict, checked_at: datetime | None = None) -> Path:
    """Write the document with both hashes recomputed. `checked_at` is the given time, or now.

    """
    doc = copy.deepcopy(doc)
    doc["checked_at"] = _stamp(checked_at or datetime.now(timezone.utc))
    doc["contract_sha256"] = SCHEMA_SHA256
    doc["content_sha256"] = _body_hash(doc)
    # Atomic, as a real delivery is: a temp file in the same directory, then a rename over the target.
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    os.replace(tmp, path)
    return Path(path)
