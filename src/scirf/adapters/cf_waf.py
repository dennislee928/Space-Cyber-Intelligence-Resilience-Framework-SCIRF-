"""M5 CF WAF adapter (Security Event Adapter).

Normalises two Cloudflare record types into SCIRF SecurityEvents:
  * Security Center attack-surface issues — the input CF_WAF_EVENT_QUANTUM_ANALYSIS
    consumes (``result.issues[]``), using its severity mapping
    (Low=1, Moderate=2, Critical=3);
  * firewall events (GraphQL ``firewallEventsAdaptive`` shape) — client IP,
    action and rule, used by the ``external_intel`` decision stage.

Experiments read recorded exports only (integration/adapters/cf-waf/fixtures),
never the live Cloudflare API, and never submit IBM Quantum jobs.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..paths import ADAPTER_DATA
from ..plugins import AdapterPlugin
from .base import security_event

FIXTURE = ADAPTER_DATA / "cf-waf" / "fixtures" / "security-events.json"
FLAG_ACTIONS = {"block", "challenge", "managed_challenge", "jschallenge"}
# CF_WAF_EVENT_QUANTUM_ANALYSIS.preprocess_data severity_mapping, onto OCSF severity_id
M5_SEVERITY = {"Low": 1, "Moderate": 2, "Critical": 3}
M5_TO_OCSF = {0: 0, 1: 2, 2: 3, 3: 5}


def load(path: Path = FIXTURE) -> dict:
    return json.loads(Path(path).read_text())


def firewall_to_events(records: list[dict]) -> list[dict]:
    out = []
    for r in records:
        flagged = r["action"] in FLAG_ACTIONS
        out.append(security_event(
            module="M5", product="cloudflare-waf", activity=f"waf.{r['action']}", time=r["datetime"],
            class_uid=4001, severity="medium" if flagged else "info",
            message=f"{r.get('ruleId')} on {r.get('clientRequestHTTPHost')}{r.get('clientRequestPath', '')}",
            disposition="blocked" if r["action"] == "block" else ("escalated" if flagged else "logged"),
            src_endpoint={"ip": r["clientIP"]},
            finding={"rule_id": str(r.get("ruleId", "")), "title": f"WAF {r['action']}"},
            label="unlabelled", original=r,
        ))
    return out


def issues_to_events(security_center: dict) -> list[dict]:
    out = []
    for issue in security_center.get("result", {}).get("issues", []):
        sev = M5_SEVERITY.get(issue["severity"], 0)
        out.append(security_event(
            module="M5", product="cloudflare-security-center", activity=f"posture.{issue['issue_class']}",
            time=issue.get("timestamp", "1970-01-01T00:00:00Z"), class_uid=2004, severity=M5_TO_OCSF[sev],
            message=f"{issue.get('issue_type')} on {issue.get('subject')}",
            disposition="detected", finding={"rule_id": issue.get("issue_type", ""), "title": issue["issue_class"]},
            label="unlabelled", original=issue,
        ))
    return out


def flagged_ips(path: Path = FIXTURE) -> list[str]:
    """Client IPs that a WAF rule blocked or challenged."""
    events = firewall_to_events(load(path)["firewall_events"])
    return sorted({e["src_endpoint"]["ip"] for e in events if e["disposition"] in {"blocked", "escalated"}})


PLUGIN = AdapterPlugin(name="cf_waf", module_ids=("M5",), kinds=("ingest", "stage"),
                       description="Cloudflare WAF / Security Center events (recorded fixtures) → SecurityEvent",
                       to_security_events=lambda doc: (firewall_to_events(doc["firewall_events"])
                                                       + issues_to_events(doc["security_center"])))
