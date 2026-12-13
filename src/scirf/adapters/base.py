"""Helpers shared by adapters."""

from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import UTC, datetime
from typing import Any

from .. import __version__, contracts

SEVERITY_ID = {"unknown": 0, "info": 1, "informational": 1, "low": 2, "medium": 3, "moderate": 3,
               "high": 4, "critical": 5, "fatal": 6, "note": 1, "warning": 3, "error": 4, "none": 1}


def iso(ts: datetime | str) -> str:
    if isinstance(ts, str):
        return ts
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC).isoformat().replace("+00:00", "Z")


def stable_id(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:20]


def severity_id(name: str | None) -> int:
    return SEVERITY_ID.get(str(name or "unknown").lower(), 0)


def security_event(*, module: str, product: str, activity: str, time: datetime | str, class_uid: int,
                   severity: str | int = "info", original: Any = None, product_version: str = __version__,
                   **fields: Any) -> dict:
    """Build and validate one unified SecurityEvent."""
    ev = {
        "event_id": fields.pop("event_id", None) or stable_id(module, activity, iso(time), original),
        "time": iso(time),
        "class_uid": class_uid,
        "severity_id": severity if isinstance(severity, int) else severity_id(severity),
        "module": module,
        "activity": activity,
        "metadata": {"product": product, "version": product_version},
    }
    if original is not None:
        ev["metadata"]["original"] = original
    ev.update({k: v for k, v in fields.items() if v is not None})
    return contracts.validate("security-event", ev)


def gh_api(path: str, *, raw: bool = False, paginate: bool = False) -> Any:
    cmd = ["gh", "api", path]
    if raw:
        cmd += ["-H", "Accept: application/vnd.github.raw"]
    if paginate:
        cmd += ["--paginate", "--slurp"]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=120).stdout
    if raw:
        return out
    data = json.loads(out)
    if paginate:  # --slurp wraps pages in an outer list
        return [item for page in data for item in page]
    return data
