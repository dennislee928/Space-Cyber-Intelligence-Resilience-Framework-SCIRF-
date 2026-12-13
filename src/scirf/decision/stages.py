"""Decision stages.

Mandatory stages enforce policy and may DENY. Advisory stages (AI) may only
ESCALATE to a human; they never hold control authority. Baseline auth and
RBAC are always on — an experiment toggles research modules, not basic
security.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from datetime import timedelta

import numpy as np

from ..adapters import agentforge, erh, pqc
from ..geoai.features import FeatureTable
from ..geoai.models import Detector
from ..scenarios import DANGEROUS_COMMANDS


@dataclass
class Signal:
    stage: str
    kind: str      # mandatory | advisory
    module: str
    verdict: str   # pass | deny | escalate | skipped
    score: float | None = None
    reason: str = ""
    latency_us: float = 0.0

    def as_dict(self) -> dict:
        return {"stage": self.stage, "kind": self.kind, "module": self.module, "verdict": self.verdict,
                "score": self.score, "reason": self.reason, "latency_us": round(self.latency_us, 3)}


class Stage:
    name = ""
    kind = "mandatory"
    module = "scirf"

    def evaluate(self, i: int, ev: dict) -> Signal:  # pragma: no cover - interface
        raise NotImplementedError

    def sig(self, verdict: str, reason: str = "", score: float | None = None, latency_us: float = 0.0) -> Signal:
        return Signal(self.name, self.kind, self.module, verdict, score, reason, latency_us)


class BaselineAuth(Stage):
    """Bearer-token authentication, as in actinspace ttc-gateway authMiddleware."""
    name, module = "baseline_auth", "C1"

    def evaluate(self, i, ev):
        return self.sig("pass") if ev["token_valid"] else self.sig("deny", "missing or invalid bearer token")


class RBAC(Stage):
    """actinspace ttc-gateway policy rule dangerous-command-admin-only."""
    name, module = "rbac", "C1"

    def evaluate(self, i, ev):
        if ev["command"] in DANGEROUS_COMMANDS and ev["role"] != "admin":
            return self.sig("deny", f"command '{ev['command']}' requires admin role, got '{ev['role']}'")
        return self.sig("pass")


class CryptoProof(Stage):
    """Signed, fresh, non-replayed commands and signed telemetry (M1 / crypto/)."""
    name, module = "crypto_proof", "M1"

    def __init__(self, signer: str, costs: dict[str, pqc.SignerCost], replay_window_s: float,
                 backend: str = "model", service: pqc.CryptoService | None = None):
        if signer not in costs:
            raise ValueError(f"no benchmark cost for signer {signer!r}; have {sorted(costs)}")
        self.signer, self.cost, self.window = signer, costs[signer], timedelta(seconds=replay_window_s)
        self.backend, self.service = backend, service
        self.seen: set[str] = set()
        self._rng = np.random.default_rng(0)
        if backend == "service" and (service is None or not service.health()):
            raise RuntimeError("crypto_backend=service but scirf-crypto is not reachable")

    def _verify(self, ev: dict) -> tuple[bool, bool, float]:
        if self.backend == "model":
            return ev["sig_valid"], ev["tlm_sig_valid"], 2 * self.cost.verify_us_p50
        msg = pqc.command_bytes(ev)
        sig = self.service.sign(self.signer, msg) if ev["sig_valid"] else self._rng.bytes(self.cost.signature_bytes)
        ok_cmd, us1 = self.service.verify(self.signer, msg, sig)
        tlm = pqc.telemetry_bytes(ev["telemetry"])
        tsig = self.service.sign(self.signer, tlm)
        presented = tlm if ev["tlm_sig_valid"] else tlm + b"#tampered"
        ok_tlm, us2 = self.service.verify(self.signer, presented, tsig)
        return ok_cmd, ok_tlm, us1 + us2

    def evaluate(self, i, ev):
        ok_cmd, ok_tlm, us = self._verify(ev)
        if not ok_cmd:
            return self.sig("deny", f"{self.signer} command signature invalid", latency_us=us)
        if ev["nonce"] in self.seen:
            return self.sig("deny", "nonce reuse (replay)", latency_us=us)
        if ev["time"] - ev["signed_at"] > self.window:
            return self.sig("deny", "stale signature (outside replay window)", latency_us=us)
        self.seen.add(ev["nonce"])
        if not ok_tlm:
            return self.sig("deny", f"{self.signer} telemetry signature invalid", latency_us=us)
        return self.sig("pass", latency_us=us)


class GeoPlausibility(Stage):
    """Deterministic geospatial policy: visibility window + station geofence (C2)."""
    name, module = "geo_plausibility", "C2"

    def __init__(self, ft: FeatureTable, uncertainty_aware: bool, p_min: float):
        self.ft, self.aware, self.p_min = ft, uncertainty_aware, p_min
        self.elev = ft.column("elevation_deg")
        self.p_in = ft.column("p_inside")

    def evaluate(self, i, ev):
        t = time.perf_counter()
        if self.elev[i] < self.ft.extra["min_elevation_deg"][i]:
            return self.sig("deny", f"satellite below horizon of {ev['station_id']} "
                                    f"(elevation {self.elev[i]:.1f}°)", float(self.elev[i]),
                            (time.perf_counter() - t) * 1e6)
        if self.aware:
            ok, score = self.p_in[i] >= self.p_min, float(self.p_in[i])
            why = f"P(inside geofence)={self.p_in[i]:.3g} < {self.p_min}"
        else:
            d, r = self.ft.extra["dist_m"][i], self.ft.extra["fence_m"][i]
            ok, score, why = d <= r, float(d), f"reported origin {d / 1000:.1f} km from station > {r / 1000:.0f} km"
        lat = (time.perf_counter() - t) * 1e6
        return self.sig("pass", score=score, latency_us=lat) if ok else self.sig("deny", why, score, lat)


class GeoAIAnomaly(Stage):
    name, kind, module = "geoai_anomaly", "advisory", "C2"

    def __init__(self, detector: Detector, ft: FeatureTable):
        t = time.perf_counter()
        self.scores = detector.scores(ft)
        self.per_event_us = (time.perf_counter() - t) * 1e6 / max(len(self.scores), 1)
        self.threshold, self.model = detector.threshold, detector.name

    def evaluate(self, i, ev):
        s = float(self.scores[i])
        if s >= self.threshold:
            return self.sig("escalate", f"{self.model} anomaly score {s:.3f} ≥ {self.threshold:.3f}", s,
                            self.per_event_us)
        return self.sig("pass", score=s, latency_us=self.per_event_us)


class ERHRisk(Stage):
    name, kind, module = "erh_risk", "advisory", "M4"

    def __init__(self, scorer: erh.Scorer, threshold: float):
        self.scorer, self.threshold = scorer, threshold
        self.records: list[tuple[float, bool, float]] = []
        self.indices: list[int] = []

    def evaluate(self, i, ev):
        r = self.scorer.score(ev)
        self.records.append((r.risk, ev["label"] == "attack", r.complexity))
        self.indices.append(i)
        if r.risk >= self.threshold:
            return self.sig("escalate", f"ERH risk {r.risk:.0f}/100 ≥ {self.threshold:.0f}", r.risk, r.latency_us)
        return self.sig("pass", score=r.risk, latency_us=r.latency_us)


class AgentPolicy(Stage):
    name, module = "agent_policy", "M2"

    def __init__(self, guard: agentforge.Guard):
        self.guard = guard

    def evaluate(self, i, ev):
        if ev["actor_type"] != "ai_agent":
            return self.sig("skipped", "human actor")
        d = self.guard.explain(agentforge.argv_for(ev["command"], ev["satellite_id"], ev["station_id"]))
        if d.effect == "deny":
            return self.sig("deny", f"afg rule {d.rule_id}: deny", latency_us=d.latency_us)
        if d.effect == "require-approval" and not ev["approved"]:
            return self.sig("escalate", f"afg rule {d.rule_id}: human approval required", latency_us=d.latency_us)
        return self.sig("pass", f"afg rule {d.rule_id}: {d.effect}", latency_us=d.latency_us)


class ExternalIntel(Stage):
    name, kind, module = "external_intel", "advisory", "M5"

    def __init__(self, flagged_ips: list[str]):
        self.flagged = set(flagged_ips)

    def evaluate(self, i, ev):
        if ev["src_ip"] in self.flagged:
            return self.sig("escalate", f"source {ev['src_ip']} blocked/challenged by WAF")
        return self.sig("pass")


def crypto_service_from_env(url: str | None) -> pqc.CryptoService:
    return pqc.CryptoService(url or os.environ.get("SCIRF_CRYPTO_URL"))
