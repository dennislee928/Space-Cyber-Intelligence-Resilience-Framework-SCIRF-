from datetime import timedelta

import numpy as np
import pytest

from scirf import contracts
from scirf.adapters import pqc
from scirf.decision import stages as st
from scirf.decision.pipeline import Pipeline
from scirf.geoai import evaluate, features, models
from scirf.orchestrator import experiment


def test_temporal_split_has_no_leakage(small_scenario):
    ft = features.build(small_scenario)
    early, late = evaluate.split_by_time(ft, 0.75)
    assert ft.times[early].max() <= ft.times[late].min()
    assert early.sum() and late.sum()


def test_threshold_for_fpr_respects_target():
    rng = np.random.default_rng(0)
    y = np.r_[np.zeros(1000, int), np.ones(50, int)]
    s = np.r_[rng.normal(0, 1, 1000), rng.normal(3, 1, 50)]
    thr = models.threshold_for_fpr(s, y, 0.02)
    assert ((s >= thr) & (y == 0)).sum() <= 0.02 * (y == 0).sum()


def test_feature_sets_are_nested():
    b, g, u = (set(features.FEATURE_SETS[k]) for k in ("ml_base", "ml_geo", "ml_geo_uncertainty"))
    assert b < g < u


def test_ladder_runs(small_scenario):
    r = evaluate.run_ladder(3, duration_h=12, models_to_run=("rule", "ml_base", "ml_geo"))
    for m in r["models"].values():
        assert 0 <= m["f1"] <= 1 and 0 <= m["fpr"] <= 1


class _Always(st.Stage):
    def __init__(self, name, kind, verdict):
        self.name, self.kind, self.verdict = name, kind, verdict

    def evaluate(self, i, ev):
        return self.sig(self.verdict, "test")


def _ev(**kw):
    from datetime import UTC, datetime
    t = datetime(2027, 3, 1, tzinfo=UTC)
    base = {"event_id": "e1", "time": t, "signed_at": t - timedelta(seconds=1), "nonce": "n1", "sig_valid": True,
            "tlm_sig_valid": True, "token_valid": True, "command": "health_check", "role": "operator",
            "actor_type": "human", "approved": False, "satellite_id": "SAT-1", "station_id": "GS-GLA",
            "src_ip": "192.0.2.10", "label": "benign",
            "telemetry": {"satelliteId": "SAT-1", "batteryLevel": 80.0, "status": "nominal"}}
    base.update(kw)
    return base


def test_mandatory_policy_runs_before_advisory_and_wins():
    p = Pipeline("T", [_Always("geoai_anomaly", "advisory", "escalate"), _Always("rbac", "mandatory", "deny")])
    d = p.decide(0, _ev())
    assert [s["stage"] for s in d["signals"]] == ["rbac", "geoai_anomaly"]
    assert d["decision"] == "deny" and d["decided_by"] == "rbac"
    assert d["signals"][1]["verdict"] == "skipped"
    contracts.validate("risk-decision", d)


def test_advisory_alone_can_only_escalate():
    d = Pipeline("T", [_Always("erh_risk", "advisory", "escalate")]).decide(0, _ev())
    assert d["decision"] == "require_human"


def test_rbac_mirrors_actinspace_rule():
    assert st.RBAC().evaluate(0, _ev(command="deorbit", role="operator")).verdict == "deny"
    assert st.RBAC().evaluate(0, _ev(command="deorbit", role="admin")).verdict == "pass"
    assert st.RBAC().evaluate(0, _ev(command="health_check", role="operator")).verdict == "pass"


def test_crypto_proof_model_backend_catches_forgery_replay_tamper():
    cp = st.CryptoProof("ml-dsa-65", pqc.load_costs(), 120)
    assert cp.evaluate(0, _ev()).verdict == "pass"
    assert cp.evaluate(1, _ev(nonce="n1")).verdict == "deny"                      # replayed nonce
    assert cp.evaluate(2, _ev(nonce="n2", sig_valid=False)).verdict == "deny"     # forged
    stale = _ev(nonce="n3")
    stale["signed_at"] = stale["time"] - timedelta(minutes=30)
    assert cp.evaluate(3, stale).verdict == "deny"                                # stale
    assert cp.evaluate(4, _ev(nonce="n4", tlm_sig_valid=False)).verdict == "deny"  # telemetry tamper


def test_crypto_proof_service_backend_real_signatures(crypto_service):
    cp = st.CryptoProof("ml-dsa-65", pqc.load_costs(), 120, backend="service", service=crypto_service)
    ok = cp.evaluate(0, _ev(nonce="s1"))
    assert ok.verdict == "pass" and ok.latency_us > 0
    assert cp.evaluate(1, _ev(nonce="s2", sig_valid=False)).verdict == "deny"
    assert cp.evaluate(2, _ev(nonce="s3", tlm_sig_valid=False)).verdict == "deny"


@pytest.mark.parametrize("exp_id", ["E0", "E5"])
def test_experiment_run_writes_valid_results(tmp_path, exp_id):
    cfg = experiment.resolve(experiment.find(exp_id))
    cfg["scenario"]["duration_h"] = 12
    cfg["settings"]["agent_guard_backend"] = "builtin"
    r = experiment.run(cfg, seed=11, out_root=tmp_path)
    assert (r.out_dir / "metrics.json").exists() and (r.out_dir / "run.json").exists()
    assert len(r.decisions) == r.metrics["n_events"]
    if exp_id == "E0":
        # baseline: only tokenless forgeries are caught
        assert r.metrics["per_attack_recall"].get("replay", 0) == 0
    else:
        assert r.metrics["attack_recall"] > 0.8


def test_same_seed_same_events_across_experiments(tmp_path):
    a = experiment.resolve(experiment.find("E0"))
    b = experiment.resolve(experiment.find("E7"))
    for c in (a, b):
        c["scenario"]["duration_h"] = 12
        c["settings"]["agent_guard_backend"] = "builtin"
        c["settings"]["erh_backend"] = "surrogate"
    ra = experiment.run(a, 5, out_root=tmp_path)
    rb = experiment.run(b, 5, out_root=tmp_path)
    assert [d["event_id"] for d in ra.decisions] == [d["event_id"] for d in rb.decisions]
