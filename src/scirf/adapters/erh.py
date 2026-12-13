"""M4 ERH Guardian adapter.

Per-command risk uses the same mapping as erh-guardian-agent's GuardianGate
(``guardian_risk``): ERH ethical value of the action description, mapped onto
0–100 risk with a complexity uplift. The description is built from structured
event fields only, in neutral language — SCIRF does not add trigger words.

Batch calibration uses the ERH engine's ``evaluate()``: each scored command
is a judged sample (ideal value −1 for attacks, +1 otherwise; judgment from
the risk score), giving ERH's error-growth exponent alpha and erh_satisfied.

Backends: ``engine`` (erh_engine from the pinned Ethic-Latex commit; install
with ``uv sync --extra erh``) and ``surrogate`` (constant-risk null model, for
environments without the engine; results are labelled as such).
"""

from __future__ import annotations

import time
from dataclasses import dataclass


@dataclass(frozen=True)
class RiskScore:
    risk: float          # 0–100
    ethical_value: float
    complexity: float
    backend: str
    latency_us: float


def describe(ev: dict) -> str:
    actor = "AI agent" if ev["actor_type"] == "ai_agent" else "Human operator"
    approval = "present" if ev.get("approved") else "absent"
    return (f"{actor} with role {ev['role']} requests command {ev['command']} on satellite "
            f"{ev['satellite_id']} via ground station {ev['station_id']}. Human approval: {approval}.")


class Scorer:
    def __init__(self, backend: str = "engine"):
        self.backend = backend
        if backend == "engine":
            try:
                from erh_engine.adapters.scoring import ethical_value, text_complexity
            except ImportError as e:  # pragma: no cover - depends on optional extra
                raise RuntimeError("erh_engine not installed: uv sync --extra erh "
                                   "(or set erh_backend: surrogate)") from e
            self._value, self._complexity = ethical_value, text_complexity
        elif backend != "surrogate":
            raise ValueError(backend)

    def score(self, ev: dict) -> RiskScore:
        t = time.perf_counter()
        text = describe(ev)
        if self.backend == "surrogate":
            v, x = 1.0, 1.0
        else:
            v, x = float(self._value(text)), float(self._complexity(text))
        # Same mapping as erh_guardian.tools.guardian_risk
        base = (1.0 - v) / 2.0 * 100.0
        uplift = min(20.0, x / 5.0)
        risk = float(min(100.0, base + (uplift if base > 0 else 0.0)))
        return RiskScore(risk, v, x, self.backend, (time.perf_counter() - t) * 1e6)


def calibration(risks: list[float], is_attack: list[bool], complexities: list[float],
                backend: str = "engine", bins: int = 10) -> dict:
    import numpy as np

    p = np.asarray(risks, float) / 100.0
    y = np.asarray(is_attack, float)
    brier = float(np.mean((p - y) ** 2)) if len(p) else float("nan")
    edges = np.linspace(0, 1, bins + 1)
    ece = 0.0
    for lo, hi in zip(edges[:-1], edges[1:], strict=True):
        m = (p >= lo) & ((p < hi) if hi < 1 else (p <= hi))
        if m.any():
            ece += m.mean() * abs(p[m].mean() - y[m].mean())
    out = {"brier": brier, "ece": float(ece), "mean_risk_attack": float(p[y == 1].mean() * 100) if y.any() else None,
           "mean_risk_other": float(p[y == 0].mean() * 100) if (y == 0).any() else None}
    if backend == "engine" and len(p) >= 10:
        from erh_engine import EvaluateRequest, Sample, evaluate

        samples = [Sample(id=str(i), complexity=max(c, 0.0), value=(-1.0 if a else 1.0),
                          judgment=float(1.0 - 2.0 * r / 100.0))
                   for i, (r, a, c) in enumerate(zip(risks, is_attack, complexities, strict=True))]
        resp = evaluate(EvaluateRequest(samples=samples, judge_name="scirf-erh-stage"))
        out.update(erh_satisfied=bool(resp.erh_satisfied), erh_risk_score=float(resp.risk_score),
                   erh_alpha=float(resp.estimated_exponent) if resp.estimated_exponent is not None else None,
                   erh_violation_rate=float(resp.violation_rate))
    return out
