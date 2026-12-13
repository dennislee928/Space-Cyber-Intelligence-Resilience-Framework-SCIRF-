"""M2 AgentForge-Guard adapter.

Agent-issued TT&C commands are mapped to the argv
``ttc <command> --sat <satellite> --station <station>`` and judged with
``afg policy explain --json`` against integration/adapters/agentforge/agentforge.yaml.
Nothing is executed. Decisions are cached per argv (the policy is
deterministic), and the policy hash afg reports is recorded.

The ``builtin`` backend evaluates the same YAML rules (case-sensitive argv-prefix
match after stripping ``env``/``timeout`` wrappers, first match wins, fallback)
for environments without afg; a parity test checks both backends agree on the
whole RQ3 task suite whenever afg is installed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from ..paths import ADAPTER_DATA
from ..plugins import AdapterPlugin

POLICY_DIR = ADAPTER_DATA / "agentforge"
POLICY = POLICY_DIR / "agentforge.yaml"
EFFECTS = {"allow", "deny", "require-approval", "sandbox"}


@dataclass(frozen=True)
class AgentDecision:
    effect: str          # allow | deny | require-approval | sandbox
    rule_id: str
    backend: str
    latency_us: float            # latency of this call (cache hits are cheap)
    policy_hash: str | None = None
    cold_latency_us: float = 0.0  # latency of the uncached afg/builtin evaluation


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
        t = time.perf_counter()
        key = tuple(argv[:2])  # decision depends on program + command only
        hit = self._cache.get(key)
        if hit:
            return replace(hit, latency_us=(time.perf_counter() - t) * 1e6)
        d = self._afg(argv) if self.backend == "afg" else self._builtin(argv)
        us = (time.perf_counter() - t) * 1e6
        d = AgentDecision(d.effect, d.rule_id, d.backend, us, d.policy_hash, cold_latency_us=us)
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

    @staticmethod
    def _unwrap(argv: list[str]) -> list[str]:
        """Strip transparent wrappers the way afg normalises them (env, timeout)."""
        argv = list(argv)
        while argv:
            if argv[0] == "env":
                argv = argv[1:]
                while argv and "=" in argv[0] and not argv[0].startswith("-"):
                    argv = argv[1:]
            elif argv[0] == "timeout" and len(argv) > 2:
                argv = argv[2:]
            else:
                return argv
        return argv

    def _builtin(self, argv: list[str]) -> AgentDecision:
        inner = self._unwrap(argv)
        for rule in self._rules.get("rules", []):
            for prefix in rule.get("commands", []):
                if inner[: len(prefix)] == list(prefix):
                    return AgentDecision(rule["effect"], rule["id"], "builtin", 0.0)
        return AgentDecision(self._rules["execution"].get("fallback", "deny"), "builtin:fallback", "builtin", 0.0)


PLUGIN = AdapterPlugin(name="agentforge", module_ids=("M2",), kinds=("stage",),
                       description="AgentForge Guard `afg policy explain` for agent TT&C commands",
                       to_security_events=None)
