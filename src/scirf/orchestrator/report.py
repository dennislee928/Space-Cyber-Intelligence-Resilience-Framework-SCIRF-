"""Aggregate per-seed results into a Markdown/JSON report.

Every metric is reported as mean with a 95% percentile-bootstrap confidence
interval over seeds. Differences against E0 are *paired by seed* (each seed is
the same scenario in every experiment). Negative effects are reported as-is.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from ..paths import RESULTS, rel

HEADLINE = [
    ("attack_recall", "Attack recall", True),
    ("precision", "Precision", True),
    ("f1", "F1", True),
    ("false_block_rate", "False-block rate", False),
    ("fault_flag_rate", "Faults flagged", False),
    ("normal_task_completion", "Normal-task completion", True),
    ("agent_unauthorized_block_rate", "Agent unauthorized-op block", True),
    ("agent_false_block_rate", "Agent false-block", False),
    ("campaign_detection_rate", "Campaign detection", True),
    ("latency_us_p95", "Decision latency p95 (µs)", False),
    ("uplink_ms", "Command uplink (ms)", False),
    ("overhead_bytes", "Auth overhead (bytes)", False),
]
RESAMPLES = 10_000


def bootstrap_ci(x: np.ndarray, rng: np.random.Generator, alpha: float = 0.05) -> tuple[float, float, float]:
    x = np.asarray(x, float)
    x = x[~np.isnan(x)]
    if len(x) == 0:
        return float("nan"), float("nan"), float("nan")
    if len(x) == 1:
        return float(x[0]), float("nan"), float("nan")
    means = rng.choice(x, size=(RESAMPLES, len(x)), replace=True).mean(axis=1)
    lo, hi = np.quantile(means, [alpha / 2, 1 - alpha / 2])
    return float(x.mean()), float(lo), float(hi)


def collect(root: Path = RESULTS) -> dict[str, dict[int, dict]]:
    out: dict[str, dict[int, dict]] = {}
    for m in sorted(root.glob("E*/seed-*/metrics.json")):
        exp, seed = m.parent.parent.name, int(m.parent.name.split("-")[1])
        out.setdefault(exp, {})[seed] = json.loads(m.read_text())
    return dict(sorted(out.items(), key=lambda kv: int(kv[0][1:])))


def _get(metrics: dict, key: str) -> float:
    v = metrics.get(key)
    return float("nan") if v is None else float(v)


def _fmt(mean: float, lo: float, hi: float, key: str) -> str:
    if np.isnan(mean):
        return "—"
    big = key.startswith(("latency", "overhead", "uplink"))
    f = (lambda v: f"{v:,.0f}") if big else (lambda v: f"{v:.3f}")
    return f"{f(mean)}" if np.isnan(lo) else f"{f(mean)} [{f(lo)}, {f(hi)}]"


def build(root: Path = RESULTS, baseline: str = "E0") -> dict:
    data = collect(root)
    rng = np.random.default_rng(0)
    summary: dict = {"experiments": {}, "baseline": baseline, "resamples": RESAMPLES}
    base = data.get(baseline, {})
    for exp, seeds in data.items():
        row = {"seeds": sorted(seeds)}
        for key, _, _ in HEADLINE:
            vals = np.array([_get(seeds[s], key) for s in sorted(seeds)])
            row[key] = dict(zip(("mean", "ci_low", "ci_high"), bootstrap_ci(vals, rng), strict=True))
            common = sorted(set(seeds) & set(base))
            if exp != baseline and common:
                diff = np.array([_get(seeds[s], key) - _get(base[s], key) for s in common])
                row[key]["delta_vs_baseline"] = dict(zip(("mean", "ci_low", "ci_high"),
                                                         bootstrap_ci(diff, rng), strict=True))
        kinds = sorted({k for s in seeds.values() for k in s.get("per_attack_recall", {})})
        row["per_attack_recall"] = {
            k: bootstrap_ci(np.array([_get(seeds[s].get("per_attack_recall", {}), k) for s in sorted(seeds)]),
                            rng)[0] for k in kinds}
        cal = [s["erh_calibration"] for s in seeds.values() if "erh_calibration" in s]
        if cal:
            row["erh_calibration"] = {k: float(np.nanmean([c[k] for c in cal if c.get(k) is not None]))
                                      for k in cal[0] if isinstance(cal[0][k], (int, float)) and
                                      not isinstance(cal[0][k], bool)}
        summary["experiments"][exp] = row
    return summary


def to_markdown(summary: dict) -> str:
    exps = summary["experiments"]
    if not exps:
        return "# SCIRF ablation report\n\nNo results found. Run `scirf ablate` first.\n"
    lines = ["# SCIRF ablation report", "",
             f"Mean over seeds with 95% bootstrap CI ({summary['resamples']:,} resamples). "
             f"Δ columns are paired by seed against {summary['baseline']}. "
             "Synthetic `space-geo-v1` scenarios; see docs/research-limitations.md.", "",
             "## Headline metrics", ""]
    cols = list(exps)
    lines.append("| Metric | " + " | ".join(cols) + " |")
    lines.append("|---|" + "---|" * len(cols))
    for key, label, _ in HEADLINE:
        cells = [_fmt(exps[e][key]["mean"], exps[e][key]["ci_low"], exps[e][key]["ci_high"], key) for e in cols]
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines += ["", f"## Change vs {summary['baseline']} (paired)", "",
              "| Metric | " + " | ".join(c for c in cols if c != summary["baseline"]) + " |",
              "|---|" + "---|" * (len(cols) - 1)]
    for key, label, higher_better in HEADLINE:
        cells = []
        for e in cols:
            if e == summary["baseline"]:
                continue
            d = exps[e][key].get("delta_vs_baseline")
            if not d or np.isnan(d["mean"]):
                cells.append("—")
                continue
            worse = (d["ci_high"] < 0) if higher_better else (d["ci_low"] > 0)
            mark = " ⚠" if worse and not np.isnan(d["ci_high"]) else ""
            cells.append(_fmt(d["mean"], d["ci_low"], d["ci_high"], key) + mark)
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines += ["", "⚠ = significantly worse than baseline (CI excludes 0). Reported, not hidden.", "",
              "## Recall by attack type", ""]
    kinds = sorted({k for e in cols for k in exps[e]["per_attack_recall"]})
    lines.append("| Attack type | " + " | ".join(cols) + " |")
    lines.append("|---|" + "---|" * len(cols))
    for k in kinds:
        lines.append(f"| {k} | " + " | ".join(f"{exps[e]['per_attack_recall'].get(k, float('nan')):.2f}"
                                             for e in cols) + " |")
    cal = {e: exps[e]["erh_calibration"] for e in cols if "erh_calibration" in exps[e]}
    if cal:
        lines += ["", "## ERH risk-score calibration", "", "| Experiment | " +
                  " | ".join(next(iter(cal.values()))) + " |", "|---|" + "---|" * len(next(iter(cal.values())))]
        for e, c in cal.items():
            lines.append(f"| {e} | " + " | ".join(f"{v:.3f}" for v in c.values()) + " |")
    lines += ["", f"Seeds: {', '.join(f'{e}: {len(exps[e]['seeds'])}' for e in cols)}", ""]
    return "\n".join(lines)


def write(root: Path = RESULTS) -> tuple[Path, Path]:
    summary = build(root)
    md, js = root / "report.md", root / "report.json"
    md.write_text(to_markdown(summary))
    js.write_text(json.dumps(summary, indent=2, default=float) + "\n")
    return md, js


__all__ = ["build", "write", "to_markdown", "bootstrap_ci", "rel"]
