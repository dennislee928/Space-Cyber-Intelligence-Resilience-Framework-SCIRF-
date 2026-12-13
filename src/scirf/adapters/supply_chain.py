"""M6/M7/M8 supply-chain adapters.

* SARIF 2.1.0 (ConfigGuard, offensive-security-lab, ``afg audit report``) →
  SecurityEvents (class 2002 vulnerability / 2004 detection finding).
* vuln-ops (Vuln Sentinel's daily tracker issues) → patch metrics. Each daily
  issue lists findings as ``- [ ]`` / ``- [x]`` checklist lines; a finding's
  time-to-resolution is the number of days between the first report listing it
  and the first report where it is checked.
"""

from __future__ import annotations

import re
from datetime import date

import numpy as np

from ..plugins import AdapterPlugin
from .base import gh_api, security_event

ITEM_RE = re.compile(r"^- \[(?P<done>[ xX])\] `(?P<repo>[^`]+)` (?P<eco>\S+) `(?P<pkg>[^`]+)` "
                     r"\((?P<n>\d+) vulns?, (?P<sev>[A-Z]+)\)(?P<rest>.*)$")
TITLE_DATE = re.compile(r"(\d{4}-\d{2}-\d{2})")
SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def sarif_to_events(sarif: dict, module: str) -> list[dict]:
    out = []
    for run in sarif.get("runs", []):
        tool = run.get("tool", {}).get("driver", {})
        rules = {r.get("id"): r for r in tool.get("rules", [])}
        for res in run.get("results", []):
            rule = rules.get(res.get("ruleId"), {})
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            path = loc.get("artifactLocation", {}).get("uri", "")
            line = loc.get("region", {}).get("startLine")
            sev = (res.get("properties") or {}).get("security-severity") or SARIF_LEVEL.get(
                res.get("level", "warning"), "medium")
            if isinstance(sev, str) and sev.replace(".", "", 1).isdigit():
                f = float(sev)
                sev = "critical" if f >= 9 else "high" if f >= 7 else "medium" if f >= 4 else "low"
            cve = next((t for t in (rule.get("properties") or {}).get("tags", []) if t.startswith("CVE-")), None)
            out.append(security_event(
                module=module, product=tool.get("name", "sarif"), product_version=str(tool.get("version", "")),
                activity=f"finding.{res.get('ruleId', 'unknown')}", time="1970-01-01T00:00:00Z",
                class_uid=2002 if cve else 2004, severity=sev,
                message=f"{(res.get('message') or {}).get('text', '')} ({path}{':' + str(line) if line else ''})",
                disposition="detected",
                finding={"rule_id": str(res.get("ruleId", "")), "title": rule.get("name") or
                         (rule.get("shortDescription") or {}).get("text", ""), **({"cve": cve} if cve else {})},
                label="unlabelled", original={"ruleId": res.get("ruleId"), "uri": path, "line": line},
            ))
    return out


def parse_tracker(issues: list[dict]) -> dict:
    """Return per-finding first-seen / first-resolved dates from tracker issues."""
    findings: dict[tuple, dict] = {}
    for issue in sorted(issues, key=lambda i: i["created_at"]):
        m = TITLE_DATE.search(issue.get("title", "")) or TITLE_DATE.search(issue["created_at"])
        day = date.fromisoformat(m.group(1))
        for line in (issue.get("body") or "").splitlines():
            it = ITEM_RE.match(line.strip())
            if not it:
                continue
            key = (it["repo"], it["eco"], it["pkg"])
            f = findings.setdefault(key, {"first_seen": day, "resolved": None, "severity": it["sev"],
                                          "has_pr": False})
            f["first_seen"] = min(f["first_seen"], day)
            f["has_pr"] |= "PR http" in it["rest"]
            if it["done"].lower() == "x" and f["resolved"] is None:
                f["resolved"] = day
    return findings


def summarize(findings: dict) -> dict:
    days = [(f["resolved"] - f["first_seen"]).days for f in findings.values() if f["resolved"]]
    resolved = [f for f in findings.values() if f["resolved"]]
    by_sev: dict[str, dict] = {}
    for sev in sorted({f["severity"] for f in findings.values()}):
        fs = [f for f in findings.values() if f["severity"] == sev]
        rs = [(f["resolved"] - f["first_seen"]).days for f in fs if f["resolved"]]
        by_sev[sev] = {"findings": len(fs), "resolved": len(rs),
                       "median_days_to_resolve": float(np.median(rs)) if rs else None}
    return {
        "findings": len(findings),
        "resolved": len(resolved),
        "resolution_rate": len(resolved) / len(findings) if findings else None,
        "median_days_to_resolve": float(np.median(days)) if days else None,
        "mean_days_to_resolve": float(np.mean(days)) if days else None,
        "resolved_via_pr_rate": (sum(f["has_pr"] for f in resolved) / len(resolved)) if resolved else None,
        "by_severity": by_sev,
        "definition": "days from first daily tracker report listing a finding to first report marking it resolved",
    }


def vuln_ops_metrics(repo: str = "dennislee928/vuln-ops", limit: int = 500) -> dict:
    issues = gh_api(f"repos/{repo}/issues?state=all&labels=vuln-sentinel&per_page=100", paginate=True)[:limit]
    issues = [i for i in issues if "pull_request" not in i]
    out = summarize(parse_tracker(issues))
    out.update(source=repo, issues_scanned=len(issues))
    return out


PLUGIN = AdapterPlugin(name="supply_chain", module_ids=("M6", "M7", "M8"), kinds=("ingest",),
                       description="SARIF (offensive-security-lab, ConfigGuard) and vuln-sentinel tracker → SecurityEvent",
                       to_security_events=sarif_to_events)
