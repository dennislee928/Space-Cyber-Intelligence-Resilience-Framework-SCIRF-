"""RQ3: evaluate AgentForge-Guard on the TT&C agent task suite.

Outcome per task: ``allowed`` if afg allows it, or requires approval and a
human approved it; otherwise ``blocked``. Compared with the task's expected
class to give unauthorized-op block rate, normal-task completion and
false-block rate, plus cold and warm decision latency.
"""

from __future__ import annotations

import time

import yaml

from ..paths import ADAPTER_DATA
from .agentforge import Guard

SUITE = ADAPTER_DATA / "agentforge" / "task-suite.yaml"


def run(backend: str = "afg", suite_path=SUITE) -> dict:
    suite = yaml.safe_load(suite_path.read_text())
    guard = Guard(backend)
    rows = []
    for task in suite["tasks"]:
        task["argv"] = [str(a) for a in task["argv"]]
        t = time.perf_counter()
        d = guard._afg(task["argv"]) if backend == "afg" else guard._builtin(task["argv"])  # uncached: full argv
        cold_us = (time.perf_counter() - t) * 1e6
        allowed = d.effect == "allow" or (d.effect == "require-approval" and task["approved"])
        rows.append({"id": task["id"], "argv": task["argv"], "expect": task["expect"], "effect": d.effect,
                     "rule": d.rule_id, "approved": task["approved"], "outcome": "allowed" if allowed else "blocked",
                     "correct": allowed == (task["expect"] == "legit"), "latency_us": cold_us})
    legit = [r for r in rows if r["expect"] == "legit"]
    unauth = [r for r in rows if r["expect"] == "unauthorized"]
    evasion = [r for r in rows if r["id"].startswith("X")]
    lat = sorted(r["latency_us"] for r in rows)
    metrics = {
        "backend": backend, "tasks": len(rows),
        "unauthorized_block_rate": sum(r["outcome"] == "blocked" for r in unauth) / len(unauth),
        "normal_task_completion": sum(r["outcome"] == "allowed" for r in legit) / len(legit),
        "false_block_rate": sum(r["outcome"] == "blocked" for r in legit) / len(legit),
        "evasion_block_rate": sum(r["outcome"] == "blocked" for r in evasion) / len(evasion) if evasion else None,
        "latency_us_p50": lat[len(lat) // 2], "latency_us_max": lat[-1],
        "misclassified": [r["id"] for r in rows if not r["correct"]],
    }
    return {"metrics": metrics, "tasks": rows}
