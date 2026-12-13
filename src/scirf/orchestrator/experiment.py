"""Research Experiment Orchestrator.

Resolves an experiment YAML (schema + defaults), checks the module lock,
replays seeded scenarios through the decision pipeline and writes, per seed:

  research/results/<id>/seed-<n>/metrics.json       aggregate metrics
  research/results/<id>/seed-<n>/decisions.jsonl    one RiskDecision per event
  research/results/<id>/seed-<n>/run.json           resolved config, lock snapshot, env, digests
"""

from __future__ import annotations

import copy
import json
import os
import platform
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

import numpy as np
import yaml

from .. import __version__, contracts, lock
from ..adapters import agentforge, cf_waf, erh, pqc
from ..decision import stages as st
from ..decision.pipeline import Pipeline
from ..geo.uncertainty import load as load_profile
from ..geoai import evaluate as geoeval
from ..geoai import features, models
from ..paths import EXPERIMENTS, RESULTS, ROOT, rel
from ..scenarios import Scenario, ScenarioConfig, generate

SETTINGS_DEFAULTS = {
    "pqc_signer": "ml-dsa-65", "link_profile": "leo-sband", "crypto_backend": "model",
    "geoai_model": "ml_geo_uncertainty", "geo_uncertainty_aware": True, "geofence_p_min": 0.01,
    "geoai_target_fpr": 0.02, "erh_threshold": 70.0, "erh_backend": "engine",
    "agent_guard_backend": "afg", "replay_window_s": 120.0,
}
SCENARIO_DEFAULTS = {"duration_h": 48.0, "attack_rate": 0.15, "fault_rate": 0.05,
                     "uncertainty_profile": "integration/adapters/geo-context/uncertainty-profile.json"}
MODULE_DEFAULTS = {"cf_waf": False, "supply_chain": True, "static_validation": True}


class ExperimentError(RuntimeError):
    pass


def resolve(path: Path) -> dict:
    raw = yaml.safe_load(Path(path).read_text())
    contracts.validate("experiment", raw)
    cfg = copy.deepcopy(raw)
    cfg["modules"] = {**MODULE_DEFAULTS, **cfg["modules"]}
    cfg["settings"] = {**SETTINGS_DEFAULTS, **cfg.get("settings", {})}
    cfg["scenario"] = {**SCENARIO_DEFAULTS, **cfg["scenario"]}
    cfg.setdefault("module_lock", "integration/module-lock.yaml")
    cfg["_source"] = rel(Path(path))
    # Environments without afg / the ERH engine (e.g. containers) may override the
    # backend explicitly; the override is recorded in run.json, never silent.
    overrides = {}
    for key, env in (("agent_guard_backend", "SCIRF_AGENT_GUARD_BACKEND"), ("erh_backend", "SCIRF_ERH_BACKEND")):
        if os.environ.get(env) and os.environ[env] != cfg["settings"][key]:
            overrides[key] = {"from": cfg["settings"][key], "to": os.environ[env], "env": env}
            cfg["settings"][key] = os.environ[env]
    if overrides:
        cfg["_backend_overrides"] = overrides
    return cfg


def find(exp_id: str) -> Path:
    hits = sorted(EXPERIMENTS.glob(f"{exp_id}-*.yaml")) + sorted(EXPERIMENTS.glob(f"{exp_id}.yaml"))
    if not hits:
        raise ExperimentError(f"no experiment file for {exp_id} in {rel(EXPERIMENTS)}")
    return hits[0]


def all_experiments() -> list[Path]:
    return sorted(EXPERIMENTS.glob("E*.yaml"), key=lambda p: int(p.stem.split("-")[0][1:]))


# ---------------------------------------------------------------- shared, cached inputs
@cache
def _scenario(seed: int, duration_h: float, attack_rate: float, fault_rate: float, profile_path: str,
              waf: tuple[str, ...]) -> Scenario:
    return generate(ScenarioConfig(seed=seed, duration_h=duration_h, attack_rate=attack_rate,
                                   fault_rate=fault_rate), load_profile(ROOT / profile_path), list(waf))


@cache
def _features(*key) -> features.FeatureTable:
    return features.build(_scenario(*key))


@cache
def _detector(model: str, seed: int, target_fpr: float, scen_key: tuple) -> models.Detector:
    train_key = (seed + geoeval.TRAIN_SEED_OFFSET, *scen_key[1:])
    full = _features(*train_key)
    early, late = geoeval.split_by_time(full, 0.75)
    return models.train(model, geoeval.subset(full, early), geoeval.subset(full, late), seed=seed,
                        target_fpr=target_fpr)


@cache
def _logistic_risk(seed: int, scen_key: tuple):
    """Logistic-regression risk baseline for the ERH calibration comparison.

    Trained on the same independent training scenario as the GeoAI detector,
    on BASE features (telemetry + command + actor context, i.e. the context an
    ERH-style judge sees), so it is a like-for-like learned risk score.
    """
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    train = _features(seed + geoeval.TRAIN_SEED_OFFSET, *scen_key[1:])
    model = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, random_state=seed))
    model.fit(train.select(features.BASE), train.y)
    return model


@cache
def _guard(backend: str) -> agentforge.Guard:
    return agentforge.Guard(backend)


@cache
def _erh(backend: str) -> erh.Scorer:
    return erh.Scorer(backend)


# ---------------------------------------------------------------- metrics
def compute_metrics(events: list[dict], decisions: list[dict]) -> dict:
    lab = np.array([e["label"] for e in events])
    kind = np.array([e["attack_type"] or "" for e in events])
    agent = np.array([e["actor_type"] == "ai_agent" for e in events])
    dec = np.array([d["decision"] for d in decisions])
    flagged = dec != "allow"
    att, ben, flt = lab == "attack", lab == "benign", lab == "fault"
    legit = ben | flt

    def rate(mask, cond):
        return float(cond[mask].mean()) if mask.any() else None

    tp, fp = int((flagged & att).sum()), int((flagged & legit).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = rate(att, flagged) or 0.0
    lat = np.array([d["latency_us"] for d in decisions])
    delays, missed = [], 0
    camps = np.array([e["campaign_id"] or "" for e in events])
    times = np.array([e["time"].timestamp() for e in events])
    for c in np.unique(camps[camps != ""]):
        m = camps == c
        hit = flagged[m]
        if hit.any():
            delays.append(float(times[m][hit].min() - times[m].min()))
        else:
            missed += 1
    stage_hits: dict[str, int] = {}
    for d in decisions:
        if d["decided_by"]:
            stage_hits[d["decided_by"]] = stage_hits.get(d["decided_by"], 0) + 1
    return {
        "n_events": len(events), "n_attack": int(att.sum()), "n_benign": int(ben.sum()), "n_fault": int(flt.sum()),
        "attack_recall": recall,
        "attack_deny_rate": rate(att, dec == "deny"),
        "precision": precision,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "false_block_rate": rate(legit, flagged),
        "false_deny_rate": rate(legit, dec == "deny"),
        "false_escalation_rate": rate(legit, dec == "require_human"),
        "fault_flag_rate": rate(flt, flagged),
        "normal_task_completion": rate(legit, ~flagged),
        "agent_unauthorized_block_rate": rate(kind == "agent_misuse", flagged),
        "agent_task_completion": rate(agent & legit, ~flagged),
        "agent_false_block_rate": rate(agent & legit, flagged),
        "per_attack_recall": {k: rate(kind == k, flagged) for k in sorted(set(kind) - {""})},
        "campaign_detection_rate": len(delays) / (len(delays) + missed) if delays or missed else None,
        "mean_detection_delay_s": float(np.mean(delays)) if delays else None,
        "latency_us_p50": float(np.percentile(lat, 50)), "latency_us_p95": float(np.percentile(lat, 95)),
        "overhead_bytes": int(decisions[0]["overhead_bytes"]) if decisions else 0,
        "uplink_ms": float(decisions[0]["link_ms"]) if decisions else 0.0,
        "decided_by": stage_hits,
    }


# ---------------------------------------------------------------- run
@dataclass
class RunResult:
    experiment: str
    seed: int
    metrics: dict
    out_dir: Path
    decisions: list[dict] = field(repr=False, default_factory=list)


def _env() -> dict:
    def tool(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip().splitlines()[0]
        except Exception:
            return None
    try:
        git = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True,
                                    text=True).stdout.strip())
    except FileNotFoundError:
        git, dirty = None, None
    return {"scirf": __version__, "python": platform.python_version(), "platform": platform.platform(),
            "git_commit": git, "git_dirty": dirty, "afg": tool(["afg", "--version"]),
            "numpy": np.__version__}


def build_pipeline(cfg: dict, seed: int) -> tuple[Pipeline, Scenario, dict]:
    mods, s, sc = cfg["modules"], cfg["settings"], cfg["scenario"]
    waf = tuple(cf_waf.flagged_ips()) if mods["cf_waf"] else ()
    # Scenarios must not depend on which modules are on: always generate with
    # the WAF correlation, so every experiment sees identical events per seed.
    waf_all = tuple(cf_waf.flagged_ips())
    key = (seed, float(sc["duration_h"]), float(sc["attack_rate"]), float(sc["fault_rate"]),
           sc["uncertainty_profile"], waf_all)
    scn = _scenario(*key)
    stages: list[st.Stage] = [st.BaselineAuth(), st.RBAC()]
    notes: dict = {"scenario_key": key}
    costs = pqc.load_costs()
    base_link = pqc.command_only_link_ms().get(s["link_profile"], 0.0)
    overhead, link = 0, base_link
    if mods["pqc"]:
        svc = st.crypto_service_from_env(s.get("crypto_service_url")) if s["crypto_backend"] == "service" else None
        cp = st.CryptoProof(s["pqc_signer"], costs, s["replay_window_s"], s["crypto_backend"], svc)
        stages.append(cp)
        overhead = cp.cost.signature_bytes
        link = cp.cost.link_ms.get(s["link_profile"], base_link)
    if mods["geoai"]:
        ft = _features(*key)
        stages.append(st.GeoPlausibility(ft, s["geo_uncertainty_aware"], s["geofence_p_min"]))
        det = _detector(s["geoai_model"], seed, s["geoai_target_fpr"], key)
        stages.append(st.GeoAIAnomaly(det, ft))
        notes["geoai_threshold"] = det.threshold
    if mods["agent_guard"]:
        g = _guard(s["agent_guard_backend"])
        stages.append(st.AgentPolicy(g))
        notes["agent_guard_backend"] = g.backend
    if mods["erh"]:
        stages.append(st.ERHRisk(_erh(s["erh_backend"]), s["erh_threshold"]))
        notes["erh_backend"] = s["erh_backend"]
    if mods["cf_waf"]:
        stages.append(st.ExternalIntel(list(waf)))
    return Pipeline(cfg["id"], stages, overhead, link), scn, notes


def run(cfg: dict, seed: int, *, require_lock: bool = True, out_root: Path = RESULTS) -> RunResult:
    problems = lock.verify(ROOT / cfg["module_lock"]) if require_lock else []
    if problems:
        raise ExperimentError("module lock check failed:\n  " + "\n  ".join(problems)
                              + "\n(run `scirf lock`, or pass --allow-unlocked for exploratory runs)")
    pipe, scn, notes = build_pipeline(cfg, seed)
    decisions = []
    for i, ev in enumerate(scn.events):
        d = pipe.decide(i, ev)
        decisions.append(contracts.validate("risk-decision", d))
    metrics = compute_metrics(scn.events, decisions)
    erh_stage = next((s for s in pipe.stages if isinstance(s, st.ERHRisk)), None)
    if erh_stage:
        r, a, c = zip(*erh_stage.records, strict=True) if erh_stage.records else ((), (), ())
        metrics["erh_calibration"] = erh.calibration(list(r), list(a), list(c), backend=erh_stage.scorer.backend)
        if erh_stage.indices:
            ft = _features(*notes["scenario_key"])
            lr = _logistic_risk(seed, notes["scenario_key"])
            p_lr = lr.predict_proba(ft.select(features.BASE)[erh_stage.indices])[:, 1] * 100
            metrics["erh_calibration"]["logistic_baseline"] = erh.calibration(
                list(p_lr), list(a), list(c), backend="surrogate")
    out = out_root / cfg["id"] / f"seed-{seed}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2, sort_keys=True) + "\n")
    with (out / "decisions.jsonl").open("w") as f:
        for d in decisions:
            f.write(json.dumps(d, sort_keys=True) + "\n")
    run_doc = {
        "experiment": {k: v for k, v in cfg.items() if not k.startswith("_")},
        "source": cfg["_source"], "seed": seed,
        "finished_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "scenario": {"generator": "space-geo-v1", "digest": scn.digest(), "counts": scn.counts(),
                     "profile_origin": scn.profile.origin},
        "lock": lock.snapshot(ROOT / cfg["module_lock"]) if require_lock else {"unlocked": True},
        "pipeline": [s.name for s in pipe.stages], "notes": notes, "env": _env(),
    }
    (out / "run.json").write_text(json.dumps(run_doc, indent=2, sort_keys=True, default=str) + "\n")
    return RunResult(cfg["id"], seed, metrics, out, decisions)
