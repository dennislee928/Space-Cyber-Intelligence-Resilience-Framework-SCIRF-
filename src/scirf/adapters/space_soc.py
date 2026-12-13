"""C1 actinspace.org Space-SOC adapter (bidirectional).

  scenario event / RiskDecision  →  SecurityEvent  →  actinspace ``Event``
  actinspace ``Event``           →  SecurityEvent

actinspace Event fields (space-soc/backend main.go): component, eventType,
command, operatorRole, decision, reason, status, message, severity
(low|medium|high|critical), ruleID, anomalyType, scenarioID, metadata (object on ingest; returned as JSON text).
"""

from __future__ import annotations

import os

import httpx

from ..plugins import AdapterPlugin
from .base import iso, security_event

OCSF_TO_SOC = {0: "low", 1: "low", 2: "low", 3: "medium", 4: "high", 5: "critical", 6: "critical"}
SOC_DECISION = {"allow": "allowed", "deny": "denied", "require_human": "pending_approval"}


def scenario_event_to_security_event(ev: dict, decision: dict | None = None) -> dict:
    disp = None
    sev = "info"
    if decision:
        disp = {"allow": "allowed", "deny": "blocked", "require_human": "escalated"}[decision["decision"]]
        sev = "info" if decision["decision"] == "allow" else ("high" if decision["decision"] == "deny" else "medium")
    return security_event(
        module="scirf", product="scirf-decision-pipeline", activity="ttc.command", time=ev["time"],
        class_uid=6003, severity=sev, event_id=ev["event_id"], disposition=disp,
        status="success" if not decision or decision["decision"] == "allow" else "failure",
        message="; ".join(decision["reasons"]) if decision and decision["reasons"] else None,
        actor={"type": ev["actor_type"], "role": ev["role"]},
        src_endpoint={"ip": ev["src_ip"], "location": {"lat": ev["reported_lat"], "lon": ev["reported_lon"]}},
        space={"satellite_id": ev["satellite_id"], "ground_station_id": ev["station_id"], "command": ev["command"],
               "pass_id": ev["pass_id"]},
        geo={"reported": {"lat": ev["reported_lat"], "lon": ev["reported_lon"]},
             "uncertainty_m": ev["uncertainty_m"], "source": ev["loc_source"]},
        finding={"rule_id": decision["decided_by"]} if decision and decision["decided_by"] else None,
        scenario_id=ev["campaign_id"], label=ev["label"],
    )


def to_soc_event(sev: dict) -> dict:
    """SecurityEvent → actinspace space-soc Event (POST /api/v1/events)."""
    space = sev.get("space", {})
    return {
        "component": "scirf-gateway",
        "eventType": "ttc_decision" if sev["activity"] == "ttc.command" else sev["activity"],
        "command": space.get("command", ""),
        "operatorRole": sev.get("actor", {}).get("role", ""),
        "decision": {"allowed": "allowed", "blocked": "denied", "escalated": "pending_approval"}.get(
            sev.get("disposition", ""), ""),
        "reason": sev.get("message", ""),
        "status": sev.get("status", "unknown"),
        "message": f"{space.get('satellite_id', '')} via {space.get('ground_station_id', '')}",
        "severity": OCSF_TO_SOC[sev["severity_id"]],
        "ruleID": (sev.get("finding") or {}).get("rule_id", ""),
        "scenarioID": sev.get("scenario_id") or "",
        # IngestRequest.Metadata is map[string]interface{}: send an object (stored as JSON text).
        "metadata": {"scirf_event_id": sev["event_id"], "geo": sev.get("geo", {}), "label": sev.get("label")},
    }


def from_soc_event(native: dict) -> dict:
    """actinspace Event → SecurityEvent."""
    sev = native.get("severity") or "low"
    disp = {"allowed": "allowed", "denied": "blocked", "pending_approval": "escalated"}.get(native.get("decision"),
                                                                                         "logged")
    return security_event(
        module="C1", product="actinspace-space-soc", activity=native.get("eventType", "event"),
        time=native.get("createdAt") or iso("1970-01-01T00:00:00Z"), class_uid=6003, severity=sev,
        event_id=f"soc-{native['id']}" if "id" in native else None, disposition=disp,
        message=native.get("reason") or native.get("message"),
        actor={"type": "unknown", "role": native.get("operatorRole", "")} if native.get("operatorRole") else None,
        space={"command": native["command"]} if native.get("command") else None,
        finding={"rule_id": native["ruleID"]} if native.get("ruleID") else None,
        scenario_id=native.get("scenarioID") or None, label="unlabelled", original=native,
    )


class SpaceSOC:
    def __init__(self, url: str | None = None, timeout: float = 5.0):
        self.url = (url or os.environ.get("SPACE_SOC_URL") or "http://127.0.0.1:18083").rstrip("/")
        self.http = httpx.Client(timeout=timeout)

    def post(self, sev: dict) -> dict:
        r = self.http.post(f"{self.url}/api/v1/events", json=to_soc_event(sev))
        r.raise_for_status()
        return r.json()

    def by_scenario(self, scenario_id: str) -> list[dict]:
        r = self.http.get(f"{self.url}/api/v1/events/scenario/{scenario_id}")
        r.raise_for_status()
        body = r.json()
        return body.get("events", body.get("data", body)) if isinstance(body, dict) else body


PLUGIN = AdapterPlugin(name="space_soc", module_ids=("C1",), kinds=("ingest", "export"),
                       description="actinspace.org Space-SOC events ↔ SecurityEvent; SCIRF decisions posted back",
                       to_security_events=lambda natives: [from_soc_event(n) for n in natives])
