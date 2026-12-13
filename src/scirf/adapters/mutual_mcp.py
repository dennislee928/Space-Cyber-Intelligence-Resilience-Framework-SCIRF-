"""M3 Mutual-MCP adapter: controlled, isolated validation harness.

Mutual-MCP is held constant across experiments (it is not an ablation
variable). SCIRF's controlled test suite replays every attack type through
the integrated decision pipeline (E5 configuration) and measures:

  coverage           attack types / test cases actually exercised
  reproducibility    share of test cases whose outcome is identical when the
                     same seed is executed twice from a fresh pipeline
  detection          share of test cases not allowed

When a Mutual-MCP backend is reachable, each run is registered through its
API (``POST /api/v1/scans``, ``GET /api/v1/metrics/summary``). Targets are
restricted to loopback / private lab addresses — the harness refuses any
other host. At the pinned commit the upstream endpoints return stub
acknowledgements; their responses are recorded verbatim and labelled.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

import httpx

from ..plugins import AdapterPlugin
from ..scenarios import ATTACK_TYPES

PER_TYPE = 10


class UnsafeTarget(ValueError):
    pass


def assert_lab_target(url: str) -> None:
    host = urlparse(url).hostname or ""
    try:
        infos = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except socket.gaierror as e:
        raise UnsafeTarget(f"cannot resolve {host!r}") from e
    for addr in infos:
        ip = ipaddress.ip_address(addr)
        if not (ip.is_loopback or ip.is_private):
            raise UnsafeTarget(f"{host} resolves to {addr}: only loopback/private lab targets are allowed")


def _outcomes(seed: int) -> dict[str, str]:
    from ..orchestrator import experiment

    experiment._scenario.cache_clear()  # fresh pipeline + scenario: tests reproducibility, not caching
    cfg = experiment.resolve(experiment.find("E5"))
    pipe, scn, _ = experiment.build_pipeline(cfg, seed)
    taken: dict[str, int] = {}
    out = {}
    for i, ev in enumerate(scn.events):
        kind = ev["attack_type"]
        if not kind or taken.get(kind, 0) >= PER_TYPE:
            continue
        taken[kind] = taken.get(kind, 0) + 1
        out[f"{kind}#{taken[kind]:02d}"] = pipe.decide(i, ev)["decision"]
    return out


def _pipeline_record() -> dict:
    from ..orchestrator import experiment

    cfg = experiment.resolve(experiment.find("E5"))
    return {"experiment": "E5", "agent_guard_backend": cfg["settings"]["agent_guard_backend"],
            "erh_backend": cfg["settings"]["erh_backend"], "backend_overrides": cfg.get("_backend_overrides", {})}


def validate(base_url: str = "http://127.0.0.1:8000", seeds: list[int] = (0, 1, 2), dry_run: bool = False) -> dict:
    per_seed = {}
    for s in seeds:
        a, b = _outcomes(s), _outcomes(s)
        per_seed[s] = {
            "cases": len(a),
            "types_covered": sorted({k.split("#")[0] for k in a}),
            "reproducible": sum(a[k] == b.get(k) for k in a) / len(a) if a else None,
            "detected": sum(v != "allow" for v in a.values()) / len(a) if a else None,
        }
    covered = set().union(*(set(v["types_covered"]) for v in per_seed.values())) if per_seed else set()
    result = {
        "suite": {"attack_types": sorted(ATTACK_TYPES), "per_type": PER_TYPE, "seeds": list(seeds)},
        "coverage": len(covered) / len(ATTACK_TYPES),
        "reproducibility_rate": min(v["reproducible"] for v in per_seed.values()) if per_seed else None,
        "per_seed": per_seed,
        "mutual_mcp": {"registered": False},
        "pipeline": _pipeline_record(),
        "ok": True,
    }
    if not dry_run:
        assert_lab_target(base_url)
        http = httpx.Client(timeout=5.0)
        try:
            health = http.get(f"{base_url}/health")
            scan = http.post(f"{base_url}/api/v1/scans", json={
                "target": "scirf-decision-pipeline", "suite": result["suite"], "summary": {
                    "coverage": result["coverage"], "reproducibility_rate": result["reproducibility_rate"]}})
            summary = http.get(f"{base_url}/api/v1/metrics/summary")
            result["mutual_mcp"] = {
                "registered": scan.status_code in (200, 201), "health": health.status_code,
                "scan_response": scan.json(), "metrics_summary": summary.json(),
                "note": "upstream endpoints at the pinned commit return stub acknowledgements",
            }
        except httpx.HTTPError as e:
            result["mutual_mcp"] = {"registered": False, "error": str(e)}
            result["ok"] = False
    return result


PLUGIN = AdapterPlugin(name="mutual_mcp", module_ids=("M3",), kinds=("harness",),
                       description="Mutual-MCP controlled validation harness (lab targets only)",
                       to_security_events=None)
