"""Live replay: drive a scenario through the running stack (deploy/compose.yaml).

For each scenario event the replayer builds the HTTP request a ground station
(or attacker) would send: legitimate commands are really signed by
scirf-crypto; forged ones carry random bytes; replays resend an earlier
signature; tampered telemetry is sent with the signature of the original.
The ground-truth label travels in the envelope for scoring only; no decision
stage reads it.

Metrics: the offline decision metrics plus end-to-end latency (p50/p95),
availability (share of requests answered without transport error or 5xx), and
MTTD (wall-clock seconds from sending an attack to its event being queryable in
Space-SOC by scenario id).
"""

from __future__ import annotations

import base64
import os
import time

import httpx
import numpy as np

from .adapters import cf_waf, pqc, space_soc
from .gateway import telemetry_bytes
from .orchestrator import experiment
from .scenarios import ScenarioConfig, generate

TOKENS = {"admin": "admin-token", "engineer": "engineer-token", "operator": "operator-token"}


def _iso(t) -> str:
    return t.isoformat().replace("+00:00", "Z")


def run(experiment_id: str, seed: int = 0, gateway_url: str = "http://127.0.0.1:8085",
        soc_url: str = "http://127.0.0.1:8083", crypto_url: str | None = None, limit: int = 0) -> dict:
    cfg = experiment.resolve(experiment.find(experiment_id))
    sc, signer = cfg["scenario"], cfg["settings"]["pqc_signer"]
    scn = generate(ScenarioConfig(seed=seed, duration_h=sc["duration_h"], attack_rate=sc["attack_rate"],
                                  fault_rate=sc["fault_rate"]), waf_flagged_ips=cf_waf.flagged_ips())
    events = scn.events[:limit] if limit else scn.events
    crypto = pqc.CryptoService(crypto_url or os.environ.get("SCIRF_CRYPTO_URL"))
    soc = space_soc.SpaceSOC(soc_url)
    http = httpx.Client(timeout=15.0)
    rng = np.random.default_rng(seed)
    sig_by_nonce: dict[str, str] = {}
    decisions, e2e_ms, ok, sent_at = [], [], 0, {}
    soc_logged, soc_errors = 0, []
    for ev in events:
        msg = pqc.command_bytes(ev)
        if ev["sig_valid"]:
            sig = sig_by_nonce.get(ev["nonce"]) or base64.b64encode(crypto.sign(signer, msg)).decode()
            sig_by_nonce.setdefault(ev["nonce"], sig)
        else:
            sig = base64.b64encode(rng.bytes(64)).decode()
        tlm = telemetry_bytes(ev["telemetry"])
        tsig_msg = tlm if ev["tlm_sig_valid"] else tlm + b"#original"
        tsig = base64.b64encode(crypto.sign(signer, tsig_msg)).decode()
        headers = {"Authorization": f"Bearer {TOKENS.get(ev['role'], 'operator-token')}"} if ev["token_valid"] else {}
        body = {"command": ev["command"], "params": {}, "satelliteId": ev["satellite_id"], "scirf": {
            "event_id": ev["event_id"], "time": _iso(ev["time"]), "station_id": ev["station_id"],
            "pass_id": ev["pass_id"], "actor_type": ev["actor_type"], "approved": ev["approved"],
            "nonce": ev["nonce"], "signed_at": _iso(ev["signed_at"]), "signature": sig, "telemetry_signature": tsig,
            "src_ip": ev["src_ip"], "reported_lat": ev["reported_lat"], "reported_lon": ev["reported_lon"],
            "loc_source": ev["loc_source"], "uncertainty_m": ev["uncertainty_m"], "telemetry": ev["telemetry"],
            "sunlit": ev["sunlit"], "label": ev["label"], "attack_type": ev["attack_type"],
            "campaign_id": ev["campaign_id"]}}
        t = time.perf_counter()
        if ev["campaign_id"] and ev["campaign_id"] not in sent_at:
            sent_at[ev["campaign_id"]] = time.time()
        try:
            r = http.post(f"{gateway_url}/command", json=body, headers=headers)
            e2e_ms.append((time.perf_counter() - t) * 1e3)
            if r.status_code < 500:
                ok += 1
            doc = r.json()
            decisions.append(doc["decision"])
            soc_logged += bool(doc.get("soc_logged"))
            if doc.get("soc_error") and not soc_errors:
                soc_errors.append(doc["soc_error"])
        except (httpx.HTTPError, ValueError, KeyError):
            e2e_ms.append((time.perf_counter() - t) * 1e3)
            decisions.append({"event_id": ev["event_id"], "decision": "allow", "reasons": ["transport error"],
                              "decided_by": None, "signals": [], "experiment": cfg["id"], "latency_us": 0,
                              "overhead_bytes": 0, "link_ms": 0})
    metrics = experiment.compute_metrics(events, decisions)
    metrics.update(soc_logged_rate=soc_logged / len(events) if events else None,
                   soc_first_error=soc_errors[0] if soc_errors else None)
    mttd = []
    flagged_campaigns = {ev["campaign_id"] for ev, d in zip(events, decisions, strict=True)
                         if ev["campaign_id"] and d["decision"] != "allow"}
    for cid in sorted(flagged_campaigns):
        try:
            logged = soc.by_scenario(cid)
        except (httpx.HTTPError, ValueError):
            continue
        times = [r.get("createdAt") for r in logged if isinstance(r, dict) and r.get("createdAt")]
        if times:
            from datetime import datetime
            first = min(datetime.fromisoformat(x.replace("Z", "+00:00")).timestamp() for x in times)
            mttd.append(max(first - sent_at[cid], 0.0))
    metrics.update(
        mode="live", requests=len(events), availability=ok / len(events) if events else None,
        e2e_latency_ms_p50=float(np.percentile(e2e_ms, 50)) if e2e_ms else None,
        e2e_latency_ms_p95=float(np.percentile(e2e_ms, 95)) if e2e_ms else None,
        mttd_s_mean=float(np.mean(mttd)) if mttd else None, mttd_campaigns=len(mttd),
    )
    return {"metrics": metrics, "decisions": decisions}
