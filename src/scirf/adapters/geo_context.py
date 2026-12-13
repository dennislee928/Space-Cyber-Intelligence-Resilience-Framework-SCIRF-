"""C2 geo-context-live adapter.

Builds SCIRF's location-uncertainty profile from geo-context-live's measured
geolocation error (research/output/geolocation_error.live.json) at a pinned
commit. Writes integration/adapters/geo-context/uncertainty-profile.json, which
`scirf lock` then hashes, so every experiment records the exact profile used.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

from ..paths import ADAPTER_DATA
from ..plugins import AdapterPlugin
from .base import gh_api

REPO = "dennislee928/geo-context-live"
ERROR_FILE = "research/output/geolocation_error.live.json"
PROFILE_PATH = ADAPTER_DATA / "geo-context" / "uncertainty-profile.json"

# Explicit modelling assumptions (not measured by geo-context-live).
GNSS = {"mean_error_m": 8.0, "claimed_r95_m": 30.0, "tail_p": 0.01, "tail_scale": 10.0,
        "provenance": "assumption: consumer GNSS, open sky (typical published accuracy)"}
IP_TAIL = {"tail_p": 0.05, "tail_scale": 20.0}
CLAIMED_R95_FALLBACK_FACTOR = 3.0


def build_profile(error_doc: dict, commit: str) -> dict:
    sources = {"gnss": GNSS}
    coverage = error_doc.get("coverage", {})
    for stat in error_doc["error_stats"]:
        src = stat["source"]
        mean = float(stat["mean_m"])
        if not math.isfinite(mean) or mean <= 0:
            continue
        cov = coverage.get(src) or {}
        radii = [r for r in cov.get("claimed_radii_m", []) if r and math.isfinite(r)]
        claimed = float(max(radii)) if radii else mean * CLAIMED_R95_FALLBACK_FACTOR
        sources[src] = {
            "mean_error_m": mean,
            "claimed_r95_m": claimed,
            **IP_TAIL,
            "provenance": (f"geo-context-live@{commit[:12]} {ERROR_FILE}: mean_m={mean}, n={stat.get('n')}; "
                           f"claimed radius {'measured' if radii else f'= {CLAIMED_R95_FALLBACK_FACTOR}×mean'}; "
                           f"tail assumed"),
        }
    return {
        "origin": f"{REPO}@{commit}:{ERROR_FILE}",
        "exported_at": error_doc.get("exported_at"),
        "synthetic": bool(error_doc.get("synthetic", False)),
        "sources": sources,
    }


def fetch(commit: str) -> dict:
    # The export contains bare NaN tokens; Python's json accepts them.
    return json.loads(gh_api(f"repos/{REPO}/contents/{ERROR_FILE}?ref={commit}", raw=True))


def sync(commit: str, out: Path = PROFILE_PATH) -> Path:
    profile = build_profile(fetch(commit), commit)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(profile, indent=2) + "\n")
    return out


PLUGIN = AdapterPlugin(name="geo_context", module_ids=("C2",), kinds=("data",),
                       description="geo-context-live location-error export → uncertainty profile pinned in the lock",
                       to_security_events=None)
