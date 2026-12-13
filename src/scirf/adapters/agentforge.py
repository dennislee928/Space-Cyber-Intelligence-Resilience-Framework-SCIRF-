"""M2 AgentForge-Guard adapter.

Agent-issued TT&C commands are mapped to the argv
``ttc <command> --sat <satellite> --station <station>`` and judged with
``afg policy explain --json`` against integration/adapters/agentforge/agentforge.yaml.
Nothing is executed. Decisions are cached per argv (the policy is
deterministic), and the policy hash afg reports is recorded.

The ``builtin`` backend evaluates the same YAML rules (exact argv-prefix
match, first match wins, fallback) for environments without afg; a parity
test checks both backends agree whenever afg is installed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..paths import ADAPTER_DATA

POLICY_DIR = ADAPTER_DATA / "agentforge"
POLICY = POLICY_DIR / "agentforge.yaml"
EFFECTS = {"allow", "deny", "require-approval", "sandbox"}


@dataclass(frozen=True)
class AgentDecision:
    effect: str          # allow | deny | require-approval | sandbox
    rule_id: str
    backend: str
    latency_us: float
    policy_hash: str | None = None


def argv_for(command: str, satellite_id: str, station_id: str) -> list[str]:
    return ["ttc", command, "--sat", satellite_id, "--station", station_id]


class Guard:
    def __init__(self, backend: str = "afg", policy: Path = POLICY):
        if backend == "afg" and not shutil.which("afg"):
            raise RuntimeError("afg not found on PATH (npm install -g agentforge-guard) — "
                               "or set agent_guard_backend: builtin")
        if backend not in {"afg", "builtin"}:
            raise ValueError(backend)
        self.backend = backend
        self.policy = policy
        self._rules = yaml.safe_load(policy.read_text())
        self._cache: dict[tuple, AgentDecision] = {}

    def explain(self, argv: list[str]) -> AgentDecision:
        key = tuple(argv[:2])  # decision depends on program + command only
        hit = self._cache.get(key)
        if hit:
            return hit
        t = time.perf_counter()
        d = self._afg(argv) if self.backend == "afg" else self._builtin(argv)
        d = AgentDecision(d.effect, d.rule_id, d.backend, (time.perf_counter() - t) * 1e6, d.policy_hash)
        self._cache[key] = d
        return d

    def _afg(self, argv: list[str]) -> AgentDecision:
        out = subprocess.run(["afg", "policy", "explain", "--json", "--", *argv], cwd=self.policy.parent,
                             capture_output=True, text=True, timeout=30)
        if out.returncode != 0:
            raise RuntimeError(f"afg policy explain failed: {out.stderr.strip()}")
        doc = json.loads(out.stdout)
        if doc["effect"] not in EFFECTS:
            raise RuntimeError(f"unexpected afg effect {doc['effect']!r}")
        return AgentDecision(doc["effect"], doc["ruleId"], "afg", 0.0, doc.get("policyHash"))

    def _builtin(self, argv: list[str]) -> AgentDecision:
        lowered = [a.lower() for a in argv]
        for rule in self._rules.get("rules", []):
            for prefix in rule.get("commands", []):
                if lowered[: len(prefix)] == [p.lower() for p in prefix]:
                    return AgentDecision(rule["effect"], rule["id"], "builtin", 0.0)
        return AgentDecision(self._rules["execution"].get("fallback", "deny"), "builtin:fallback", "builtin", 0.0)
