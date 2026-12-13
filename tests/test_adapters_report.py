import json
import shutil

import numpy as np
import pytest

from scirf import contracts
from scirf.adapters import (
    agentforge,
    agentforge_eval,
    cf_waf,
    erh,
    geo_context,
    mutual_mcp,
    space_soc,
    supply_chain,
)
from scirf.orchestrator import report


def test_agentforge_builtin_suite():
    m = agentforge_eval.run("builtin")["metrics"]
    assert m["unauthorized_block_rate"] == 1.0 and m["false_block_rate"] == 0.0


@pytest.mark.skipif(not shutil.which("afg"), reason="afg not installed")
def test_agentforge_afg_builtin_parity():
    a = {t["id"]: t["effect"] for t in agentforge_eval.run("afg")["tasks"]}
    b = {t["id"]: t["effect"] for t in agentforge_eval.run("builtin")["tasks"]}
    assert a == b


def test_agentforge_cache_reports_call_latency():
    g = agentforge.Guard("builtin")
    first = g.explain(["ttc", "deorbit", "--sat", "SAT-1"])
    second = g.explain(["ttc", "deorbit", "--sat", "SAT-2"])
    assert first.effect == second.effect == "require-approval"
    assert second.cold_latency_us == first.cold_latency_us


def test_cf_waf_normalisation():
    doc = cf_waf.load()
    evs = cf_waf.firewall_to_events(doc["firewall_events"]) + cf_waf.issues_to_events(doc["security_center"])
    assert all(contracts.errors("security-event", e) == [] for e in evs)
    ips = cf_waf.flagged_ips()
    assert "192.0.2.11" in ips and not any(ip == "192.0.2.12" for ip in ips)
    crit = [e for e in evs if e["activity"] == "posture.tls"][0]
    assert crit["severity_id"] == 5  # M5 "Critical" → OCSF critical


def test_space_soc_roundtrip(small_scenario):
    ev = small_scenario.events[0]
    dec = {"decision": "deny", "reasons": ["x"], "decided_by": "rbac"}
    sev = space_soc.scenario_event_to_security_event(ev, dec)
    native = space_soc.to_soc_event(sev)
    assert native["decision"] == "denied" and native["severity"] == "high"
    back = space_soc.from_soc_event({**native, "id": 7, "createdAt": "2027-03-01T00:00:00Z"})
    assert back["disposition"] == "blocked" and back["module"] == "C1"


def test_supply_chain_tracker_parsing():
    issues = [
        {"title": "vuln-sentinel 2026-12-01: 2/2 unresolved", "created_at": "2026-12-01T00:00:00Z", "body":
            "- [ ] `o/r` npm `a` (1 vulns, HIGH) — https://x/1\n- [ ] `o/r` npm `b` (2 vulns, CRITICAL) — https://x/2"},
        {"title": "vuln-sentinel 2026-12-04: 1/2 unresolved", "created_at": "2026-12-04T00:00:00Z", "body":
            "- [x] `o/r` npm `a` (1 vulns, HIGH) — https://x/1 · PR https://x/pull/3\n"
            "- [ ] `o/r` npm `b` (2 vulns, CRITICAL) — https://x/2"},
    ]
    s = supply_chain.summarize(supply_chain.parse_tracker(issues))
    assert s["findings"] == 2 and s["resolved"] == 1 and s["median_days_to_resolve"] == 3.0
    assert s["resolved_via_pr_rate"] == 1.0


def test_sarif_conversion():
    sarif = {"runs": [{"tool": {"driver": {"name": "ConfigGuard", "version": "0.1.3", "rules": [
        {"id": "CG-CRED-003", "name": "default-credential"}]}}, "results": [
        {"ruleId": "CG-CRED-003", "level": "error", "message": {"text": "default password"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "compose.yaml"}, "region": {"startLine": 4}}}]}]}]}
    evs = supply_chain.sarif_to_events(sarif, module="M8")
    assert len(evs) == 1 and evs[0]["severity_id"] == 4 and "compose.yaml:4" in evs[0]["message"]


def test_mutual_mcp_refuses_public_targets():
    with pytest.raises(mutual_mcp.UnsafeTarget):
        mutual_mcp.assert_lab_target("http://8.8.8.8:80")
    mutual_mcp.assert_lab_target("http://127.0.0.1:8000")


def test_erh_surrogate_and_calibration():
    s = erh.Scorer("surrogate").score({"actor_type": "ai_agent", "role": "admin", "command": "deorbit",
                                        "satellite_id": "SAT-1", "station_id": "GS-GLA", "approved": False})
    assert 0 <= s.risk <= 100
    cal = erh.calibration([0, 100, 0, 100], [False, True, False, True], [1, 1, 1, 1], backend="surrogate")
    assert cal["brier"] == 0.0 and cal["ece"] == 0.0


def test_geo_context_profile_from_export():
    doc = {"error_stats": [{"source": "ip:x", "n": 3, "mean_m": 1200.0}, {"source": "ip:nan", "mean_m": float("nan")}],
           "coverage": {"ip:x": {"claimed_radii_m": [4000.0]}}}
    p = geo_context.build_profile(doc, "a" * 40)
    assert p["sources"]["ip:x"]["claimed_r95_m"] == 4000.0 and "ip:nan" not in p["sources"]
    assert "gnss" in p["sources"]


def test_report_bootstrap_and_markdown(tmp_path):
    rng = np.random.default_rng(0)
    for exp, base in (("E0", 0.2), ("E1", 0.8)):
        for seed in range(4):
            d = tmp_path / exp / f"seed-{seed}"
            d.mkdir(parents=True)
            m = {k: base + rng.normal(0, 0.01) for k, _, _ in report.HEADLINE}
            m["per_attack_recall"] = {"replay": base}
            (d / "metrics.json").write_text(json.dumps(m))
    s = report.build(tmp_path)
    delta = s["experiments"]["E1"]["attack_recall"]["delta_vs_baseline"]
    assert delta["ci_low"] > 0.5
    md = report.to_markdown(s)
    assert "| Attack recall |" in md and "E1" in md


def test_adapter_plugins_cover_registry_and_roundtrip(small_scenario):
    from scirf import plugins, registry

    assert plugins.check_registry(registry.load()) == []
    found = {name: p for name, (_, p) in plugins.discover().items()}
    # every ingest adapter's converter yields schema-valid SecurityEvents from a recorded fixture
    waf = found["cf_waf"].to_security_events(cf_waf.load())
    soc = found["space_soc"].to_security_events([{"id": 1, "component": "ttc-gateway", "eventType": "policy_decision",
                                                   "decision": "denied", "severity": "high",
                                                   "createdAt": "2027-03-01T00:00:00Z"}])
    for ev in waf + soc:
        assert contracts.errors("security-event", ev) == []


@pytest.mark.skipif(not (shutil.which("node") and shutil.which("gh")), reason="needs node and gh")
def test_erh_node_gate_matches_python_engine(small_scenario):
    """erh-guardian-agent's TypeScript gate (locked commit) and the Python ERH engine agree exactly."""
    pytest.importorskip("erh_engine")
    try:
        node = erh.Scorer("node")
    except Exception as e:  # noqa: BLE001 - offline / unauthenticated gh
        pytest.skip(f"cannot fetch gate.ts: {e}")
    engine = erh.Scorer("engine")
    for ev in small_scenario.events[:150]:
        a, b = node.score(ev), engine.score(ev)
        assert (a.risk, a.ethical_value, a.complexity) == pytest.approx((b.risk, b.ethical_value, b.complexity))
