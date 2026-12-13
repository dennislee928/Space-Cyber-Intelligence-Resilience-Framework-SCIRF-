"""M4 ERH Guardian adapter.

Per-command risk uses the same mapping as erh-guardian-agent's GuardianGate
(``guardian_risk``): ERH ethical value of the action description, mapped onto
0–100 risk with a complexity uplift. The description is built from structured
event fields only, in neutral language — SCIRF does not add trigger words.

Batch calibration uses the ERH engine's ``evaluate()``: each scored command
is a judged sample (ideal value −1 for attacks, +1 otherwise; judgment from
the risk score), giving ERH's error-growth exponent alpha and erh_satisfied.

Backends:
- ``engine``: erh_engine from the pinned Ethic-Latex commit (``uv sync --extra erh``);
- ``node``: erh-guardian-agent's own TypeScript gate (``mcp-worker/src/gate.ts``,
  ``guardianRisk``) at the locked M4 commit, run by Node via ``erh_node.mjs``. The
  file is fetched from GitHub at that commit and checked against the commit's
  tree (git blob SHA) before use; it is cached under ``build/upstream/`` and is
  never vendored into this repo;
- ``surrogate``: constant-risk null model, for environments without either
  (results are labelled as such).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from ..plugins import AdapterPlugin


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


GATE_PATH = "mcp-worker/src/gate.ts"


def fetch_gate_ts(commit: str | None = None) -> Path:
    """gate.ts at the locked M4 commit, verified against that commit's tree."""
    from .. import lock, registry
    from ..paths import ROOT
    from .base import gh_api

    commit = commit or lock.load()["modules"]["M4"]["commit"]
    repo = registry.by_id()["M4"].repo
    dest = ROOT / "build" / "upstream" / "M4" / commit / "gate.mts"  # .mts: Node loads it as an ES module
    tree = gh_api(f"repos/{repo}/git/trees/{commit}?recursive=1")
    want = next((t["sha"] for t in tree["tree"] if t["path"] == GATE_PATH), None)
    if want is None:
        raise RuntimeError(f"{GATE_PATH} not found at {repo}@{commit}")
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(gh_api(f"repos/{repo}/contents/{GATE_PATH}?ref={commit}", raw=True))
    data = dest.read_bytes()
    got = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    if got != want:
        dest.unlink()
        raise RuntimeError(f"{GATE_PATH}: blob {got} does not match {repo}@{commit} ({want})")
    return dest


class _NodeGate:
    """Persistent Node process running erh-guardian-agent's guardianRisk()."""

    def __init__(self):
        node = shutil.which("node")
        if not node:
            raise RuntimeError("node not found (erh_backend: node needs Node >= 22.18)")
        self.gate = fetch_gate_ts()
        self.proc = subprocess.Popen(
            [node, "--disable-warning=ExperimentalWarning", str(Path(__file__).with_name("erh_node.mjs")),
             str(self.gate)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def __call__(self, text: str) -> tuple[float, float, float]:
        self.proc.stdin.write(json.dumps({"text": text}) + "\n")
        self.proc.stdin.flush()
        out = json.loads(self.proc.stdout.readline())
        if "error" in out:
            raise RuntimeError(out["error"])
        return out["riskScore"], out["ethicalValue"], out["complexity"]


class Scorer:
    def __init__(self, backend: str = "engine"):
        self.backend = backend
        if backend == "node":
            self._node = _NodeGate()
        elif backend == "engine":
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
        if self.backend == "node":  # the repo's own mapping, computed in Node
            risk, v, x = self._node(text)
            return RiskScore(float(risk), float(v), float(x), self.backend, (time.perf_counter() - t) * 1e6)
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
    auroc = None
    if 0 < y.sum() < len(y):
        from sklearn.metrics import roc_auc_score

        auroc = float(roc_auc_score(y, p))
    out = {"brier": brier, "ece": float(ece), "auroc": auroc, "base_rate": float(y.mean()) if len(y) else None,
           "mean_risk_attack": float(p[y == 1].mean() * 100) if y.any() else None,
           "mean_risk_other": float(p[y == 0].mean() * 100) if (y == 0).any() else None}
    if backend in ("engine", "node") and len(p) >= 10:
        try:  # batch statistics come from the ERH engine for either per-event backend
            from erh_engine import EvaluateRequest, Sample, evaluate
        except ImportError:
            return out

        samples = [Sample(id=str(i), complexity=max(c, 0.0), value=(-1.0 if a else 1.0),
                          judgment=float(1.0 - 2.0 * r / 100.0))
                   for i, (r, a, c) in enumerate(zip(risks, is_attack, complexities, strict=True))]
        resp = evaluate(EvaluateRequest(samples=samples, judge_name="scirf-erh-stage"))
        out.update(erh_satisfied=bool(resp.erh_satisfied), erh_risk_score=float(resp.risk_score),
                   erh_alpha=float(resp.estimated_exponent) if resp.estimated_exponent is not None else None,
                   erh_violation_rate=float(resp.violation_rate))
    return out


PLUGIN = AdapterPlugin(name="erh", module_ids=("M4",), kinds=("stage",),
                       description="ERH guardian risk score (advisory) and calibration",
                       to_security_events=None)
