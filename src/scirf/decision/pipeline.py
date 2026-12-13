"""Compose stages into the per-command decision (RiskDecision contract)."""

from __future__ import annotations

from dataclasses import dataclass, field

from .stages import Signal, Stage


@dataclass
class Pipeline:
    experiment: str
    stages: list[Stage]
    overhead_bytes: int = 0
    link_ms: float = 0.0
    signals_by_stage: dict[str, int] = field(default_factory=dict)

    def __post_init__(self):
        # Mandatory policy always evaluates before advisory AI.
        self.stages = sorted(self.stages, key=lambda s: 0 if s.kind == "mandatory" else 1)

    def decide(self, i: int, ev: dict) -> dict:
        signals: list[Signal] = []
        denied = False
        for st in self.stages:
            if denied:
                signals.append(st.sig("skipped", "short-circuit after mandatory deny"))
                continue
            s = st.evaluate(i, ev)
            signals.append(s)
            denied = s.verdict == "deny" and s.kind == "mandatory"
        deny = [s for s in signals if s.verdict == "deny"]
        esc = [s for s in signals if s.verdict == "escalate"]
        decision = "deny" if deny else ("require_human" if esc else "allow")
        first = (deny or esc or [None])[0]
        return {
            "event_id": ev["event_id"],
            "decision": decision,
            "reasons": [s.reason for s in deny + esc],
            "decided_by": first.stage if first else None,
            "signals": [s.as_dict() for s in signals],
            "experiment": self.experiment,
            "latency_us": round(sum(s.latency_us for s in signals), 3),
            "overhead_bytes": self.overhead_bytes,
            "link_ms": round(self.link_ms, 3),
        }
