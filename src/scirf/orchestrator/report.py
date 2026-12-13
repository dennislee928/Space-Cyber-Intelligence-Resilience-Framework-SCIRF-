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
            def _avg(docs):
                keys = [k for k in docs[0] if isinstance(docs[0][k], (int, float, type(None)))
                        and not isinstance(docs[0][k], bool)]
                out = {}
                for k in keys:
                    vals = [c[k] for c in docs if c.get(k) is not None]
                    out[k] = float(np.mean(vals)) if vals else None
                return out
            row["erh_calibration"] = _avg(cal)
            lr = [c["logistic_baseline"] for c in cal if "logistic_baseline" in c]
            if lr:
                row["erh_calibration_logistic"] = _avg(lr)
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
    cal_rows = []
    for e in cols:
        for key, scorer in (("erh_calibration", "ERH"), ("erh_calibration_logistic", "Logistic regression (BASE)")):
            if key in exps[e]:
                cal_rows.append((e, scorer, exps[e][key]))
    if cal_rows:
        ks = ("brier", "ece", "auroc", "base_rate", "mean_risk_attack", "mean_risk_other", "erh_alpha")
        lines += ["", "## ERH risk-score calibration vs logistic-regression baseline", "",
                  "Scored on the events that reach the ERH stage (after mandatory policy). Brier/ECE reward a "
                  "constant score when the base rate is low, so read them together with AUROC (0.5 = no "
                  "discrimination).", "",
                  "| Experiment | Scorer | " + " | ".join(ks) + " |", "|---|---|" + "---|" * len(ks)]
        for e, scorer, c in cal_rows:
            lines.append(f"| {e} | {scorer} | " + " | ".join(
                "—" if c.get(k) is None else f"{c[k]:.3f}" for k in ks) + " |")
    lines += ["", f"Seeds: {', '.join(f'{e}: {len(exps[e]['seeds'])}' for e in cols)}", ""]
    return "\n".join(lines)


LADDER_PAIRS = (("ml_geo", "ml_base"), ("ml_geo_uncertainty", "ml_geo"), ("ml_geo_uncertainty", "ml_base"))


def ladder_markdown(path: Path) -> str:
    """RQ1 section from `scirf geoai ladder` output (paired by seed)."""
    if not path.exists():
        return ""
    runs = json.loads(path.read_text())
    rng = np.random.default_rng(1)
    models = list(runs[0]["models"])
    lines = ["", "## RQ1 — GeoAI model ladder", "",
             f"Trained on scenario seed+100000, thresholds calibrated on a later validation slice "
             f"(target FPR 2%), tested on {len(runs)} unseen seeds.", "",
             "| Model | F1 | AUPRC | Recall | FPR | Faults flagged |", "|---|---|---|---|---|---|"]
    for m in models:
        cells = []
        for k in ("f1", "auprc", "recall", "fpr", "fault_flag_rate"):
            mean, lo, hi = bootstrap_ci(np.array([r["models"][m][k] for r in runs]), rng)
            cells.append(_fmt(mean, lo, hi, k))
        lines.append(f"| {m} | " + " | ".join(cells) + " |")
    lines += ["", "| Paired comparison | ΔF1 | ΔAUPRC |", "|---|---|---|"]
    for a, b in LADDER_PAIRS:
        if a in models and b in models:
            cells = []
            for k in ("f1", "auprc"):
                d = np.array([r["models"][a][k] - r["models"][b][k] for r in runs])
                cells.append(_fmt(*bootstrap_ci(d, rng), k))
            lines.append(f"| {a} − {b} | " + " | ".join(cells) + " |")
    ge = runs[0]["geofence_error"]
    lines += ["", "Geofence classification error (seed 0): " +
              ", ".join(f"{k} {v['error_rate']:.3%}" for k, v in ge.items()), ""]
    return "\n".join(lines)


LIVE_KEYS = (("requests", "Requests"), ("availability", "Availability"), ("attack_recall", "Attack recall"),
             ("false_block_rate", "False-block rate"), ("e2e_latency_ms_p50", "E2E latency p50 (ms)"),
             ("e2e_latency_ms_p95", "E2E latency p95 (ms)"), ("latency_us_p95", "Gateway decision p95 (µs)"),
             ("soc_logged_rate", "Decisions logged to Space-SOC"), ("mttd_s_mean", "MTTD (s)"),
             ("mttd_campaigns", "Campaigns with MTTD"))


def live_markdown(live_dir: Path) -> str:
    """Live-mode section from `scirf live` outputs (one machine; indicative only)."""
    runs = sorted(live_dir.glob("*.json")) if live_dir.exists() else []
    if not runs:
        return ""
    docs = {p.stem: json.loads(p.read_text()) for p in runs}
    docs = {k: v.get("metrics", v) for k, v in docs.items()}
    lines = ["", "## Live mode (actinspace stack at the locked commit)", "",
             "Single run per row on one laptop (Docker); latency is hardware-dependent.", "",
             "| Metric | " + " | ".join(docs) + " |", "|---|" + "---|" * len(docs)]
    for key, label in LIVE_KEYS:
        cells = []
        for m in docs.values():
            v = m.get(key)
            integer = key in ("requests", "mttd_campaigns") or (v is not None and abs(v) >= 100)
            cells.append("—" if v is None else f"{v:,.0f}" if integer else f"{v:.3f}")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def public_markdown(geo_dir: Path) -> str:
    """Telemetry-only baselines on public datasets (`scirf geoai public`)."""
    files = sorted(geo_dir.glob("public-*.json")) if geo_dir.exists() else []
    if not files:
        return ""
    rng = np.random.default_rng(2)
    lines = ["", "## Public-dataset check (telemetry only, no geo context)", ""]
    for f in files:
        doc = json.loads(f.read_text())
        runs, src = doc["runs"], doc.get("source", {})
        r0 = runs[0]
        lines += [f"**{src.get('name', doc['dataset'])}**"
                  + (f" (DOI {src['doi']}, {src.get('license', '')})" if src.get("doi") else "")
                  + f": dataset's own split, train {r0['n_train']} / validation {r0['n_val']} / test {r0['n_test']}"
                  f" segments, {len(r0['features'])} features, {len(runs)} model seed(s); file SHA-256 "
                  f"`{r0['file_sha256'][:16]}…`.", "",
                  "| Model | F1 | AUPRC | Recall | FPR |", "|---|---|---|---|---|"]
        for m in r0["models"]:
            cells = [_fmt(*bootstrap_ci(np.array([r["models"][m][k] for r in runs]), rng), k)
                     for k in ("f1", "auprc", "recall", "fpr")]
            lines.append(f"| {m} | " + " | ".join(cells) + " |")
        lines.append("")
    return "\n".join(lines)


def write(root: Path = RESULTS) -> tuple[Path, Path]:
    summary = build(root)
    md, js = root / "report.md", root / "report.json"
    md.write_text(to_markdown(summary) + ladder_markdown(root / "geoai" / "ladder.json")
                   + public_markdown(root / "geoai") + live_markdown(root / "live"))
    js.write_text(json.dumps(summary, indent=2, default=float) + "\n")
    return md, js


__all__ = ["build", "write", "to_markdown", "bootstrap_ci", "rel"]
