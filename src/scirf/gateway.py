"""Live mode: SCIRF decision gateway in front of actinspace ttc-gateway.

    client ──POST /command──► scirf gateway ──allow──► ttc-gateway /command ──► satellite-sim
                                   │
                                   └── every decision ──► space-soc POST /api/v1/events

Request body: the actinspace CommandRequest ({command, params, satelliteId}) plus a
``scirf`` envelope carrying what the research stages need (station, actor,
signed nonce, reported location, telemetry and signatures). The bearer token
is passed through unchanged, exactly as ttc-gateway expects it.

Responses: 200 (forwarded upstream response), 403 (deny), 202 (require_human).
Lab use only: bind to loopback or an isolated docker network.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

from .adapters import pqc, space_soc
from .decision import stages as st
from .decision.pipeline import Pipeline
from .geo.uncertainty import load as load_profile
from .geoai import features
from .orchestrator import experiment
from .paths import ROOT
from .scenarios import Scenario, ScenarioConfig

ROLE_TOKENS = {"admin-token": "admin", "engineer-token": "engineer"}  # actinspace authMiddleware mapping
HISTORY = 200


class LiveCryptoProof(st.CryptoProof):
    """Verifies the signatures the client actually sent (service backend)."""

    def _verify(self, ev):
        sig = base64.b64decode(ev["signature"]) if ev.get("signature") else b""
        ok_cmd, us1 = self.service.verify(self.signer, pqc.command_bytes(ev), sig)
        tsig = base64.b64decode(ev["telemetry_signature"]) if ev.get("telemetry_signature") else b""
        ok_tlm, us2 = self.service.verify(self.signer, telemetry_bytes(ev["telemetry"]), tsig)
        return ok_cmd, ok_tlm, us1 + us2


telemetry_bytes = pqc.telemetry_bytes


def parse_event(body: dict, auth: str | None) -> dict:
    env = body["scirf"]
    token = (auth or "")[7:] if (auth or "").startswith("Bearer ") else None
    t = datetime.fromisoformat(env["time"].replace("Z", "+00:00"))
    return {
        "event_id": env["event_id"], "time": t, "satellite_id": body.get("satelliteId", ""),
        "station_id": env["station_id"], "pass_id": env.get("pass_id"), "command": body["command"],
        "actor_type": env.get("actor_type", "human"), "role": ROLE_TOKENS.get(token or "", "operator"),
        "approved": bool(env.get("approved", False)), "token_valid": bool(token),
        "nonce": env["nonce"], "signed_at": datetime.fromisoformat(env["signed_at"].replace("Z", "+00:00")),
        "signature": env.get("signature"), "telemetry_signature": env.get("telemetry_signature"),
        "sig_valid": None, "tlm_sig_valid": None, "src_ip": env.get("src_ip", ""),
        "reported_lat": env["reported_lat"], "reported_lon": env["reported_lon"],
        "true_lat": env["reported_lat"], "true_lon": env["reported_lon"],  # unknown to the gateway
        "loc_source": env.get("loc_source", "gnss"), "uncertainty_m": float(env.get("uncertainty_m", 30.0)),
        "telemetry": env["telemetry"], "sunlit": bool(env.get("sunlit", True)),
        "label": env.get("label", "benign"), "attack_type": env.get("attack_type"),
        "fault_type": None, "campaign_id": env.get("campaign_id"),
    }


class Gateway:
    def __init__(self, experiment_id: str, seed: int = 0, ttc_url: str | None = None, soc_url: str | None = None,
                 crypto_url: str | None = None):
        self.cfg = experiment.resolve(experiment.find(experiment_id))
        self.cfg["settings"]["crypto_backend"] = "service"
        self.seed = seed
        self.ttc = (ttc_url or os.environ.get("TTC_GATEWAY_URL") or "http://127.0.0.1:8081").rstrip("/")
        self.soc = space_soc.SpaceSOC(soc_url)
        self.crypto = pqc.CryptoService(crypto_url)
        self.http = httpx.Client(timeout=10.0)
        self.history: deque[dict] = deque(maxlen=HISTORY)
        self.lock = threading.Lock()
        self._seen: set[str] = set()
        self.profile = load_profile(ROOT / self.cfg["scenario"]["uncertainty_profile"])
        mods, s = self.cfg["modules"], self.cfg["settings"]
        self.detector = None
        if mods["geoai"]:
            sc = self.cfg["scenario"]
            from .adapters import cf_waf
            key = (seed, float(sc["duration_h"]), float(sc["attack_rate"]), float(sc["fault_rate"]),
                   sc["uncertainty_profile"], tuple(cf_waf.flagged_ips()))
            self.detector = experiment._detector(s["geoai_model"], seed, s["geoai_target_fpr"], key)

    def _pipeline(self, ft: features.FeatureTable | None) -> Pipeline:
        mods, s = self.cfg["modules"], self.cfg["settings"]
        stages: list[st.Stage] = [st.BaselineAuth(), st.RBAC()]
        if mods["pqc"]:
            cp = LiveCryptoProof(s["pqc_signer"], pqc.load_costs(), s["replay_window_s"], "service", self.crypto)
            cp.seen = self._seen
            stages.append(cp)
        if mods["geoai"] and ft is not None:
            stages += [st.GeoPlausibility(ft, s["geo_uncertainty_aware"], s["geofence_p_min"]),
                       st.GeoAIAnomaly(self.detector, ft)]
        if mods["agent_guard"]:
            stages.append(st.AgentPolicy(experiment._guard(s["agent_guard_backend"])))
        if mods["erh"]:
            stages.append(st.ERHRisk(experiment._erh(s["erh_backend"]), s["erh_threshold"]))
        if mods["cf_waf"]:
            from .adapters import cf_waf
            stages.append(st.ExternalIntel(cf_waf.flagged_ips()))
        return Pipeline(self.cfg["id"], stages)

    def decide(self, ev: dict) -> dict:
        with self.lock:
            ft = None
            if self.cfg["modules"]["geoai"]:
                window = [*self.history, ev]
                scn = Scenario(ScenarioConfig(seed=self.seed), window, [], self.profile)
                ft = features.build(scn)
            decision = self._pipeline(ft).decide(len(self.history) if ft is not None else 0, ev)
            self.history.append(ev)
            return decision

    def handle(self, body: dict, auth: str | None) -> tuple[int, dict]:
        t0 = time.perf_counter()
        ev = parse_event(body, auth)
        decision = self.decide(ev)
        result: dict = {"decision": decision}
        if decision["decision"] == "allow":
            headers = {"Authorization": auth} if auth else {}
            up = self.http.post(f"{self.ttc}/command", headers=headers, json={
                "command": body["command"], "params": body.get("params") or {}, "satelliteId": body.get("satelliteId")})
            result["upstream"] = {"status": up.status_code, "body": _json(up)}
            code = 200 if up.status_code < 400 else up.status_code
        else:
            code = 403 if decision["decision"] == "deny" else 202
        try:
            self.soc.post(space_soc.scenario_event_to_security_event(ev, decision))
            result["soc_logged"] = True
        except (httpx.HTTPError, ValueError) as e:
            result["soc_logged"] = False
            result["soc_error"] = str(e)
        result["gateway_ms"] = (time.perf_counter() - t0) * 1e3
        return code, result


def _json(r: httpx.Response):
    try:
        return r.json()
    except ValueError:
        return r.text


def serve(experiment_id: str, host: str = "127.0.0.1", port: int = 8085, seed: int = 0) -> None:
    gw = Gateway(experiment_id, seed=seed)

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, doc: dict):
            data = json.dumps(doc, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if "decision" in doc:
                self.send_header("X-SCIRF-Decision", doc["decision"]["decision"])
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            if self.path == "/health":
                self._send(200, {"status": "ok", "experiment": gw.cfg["id"]})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            if self.path != "/command":
                return self._send(404, {"error": "not found"})
            n = int(self.headers.get("Content-Length", "0"))
            if n > 1 << 20:
                return self._send(413, {"error": "body too large"})
            try:
                body = json.loads(self.rfile.read(n))
                code, doc = gw.handle(body, self.headers.get("Authorization"))
            except (KeyError, ValueError) as e:
                return self._send(400, {"error": f"bad request: {e}"})
            except httpx.HTTPError as e:
                return self._send(502, {"error": f"upstream: {e}"})
            self._send(code, doc)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"scirf gateway ({gw.cfg['id']}) on http://{host}:{port} → {gw.ttc}", flush=True)
    srv.serve_forever()
