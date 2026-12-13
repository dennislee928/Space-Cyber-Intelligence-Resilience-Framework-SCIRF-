"""RQ1 evaluation: model ladder metrics, detection delay, geodesic and
geofence-classification error."""

from __future__ import annotations

import numpy as np
from sklearn.metrics import average_precision_score

from ..geo import geodesy
from ..scenarios import ScenarioConfig, generate
from . import features, models

TRAIN_SEED_OFFSET = 100_000


def split_by_time(ft: features.FeatureTable, frac: float) -> tuple[np.ndarray, np.ndarray]:
    """Boolean masks (early, late) splitting at the `frac` time quantile —
    no sample in `late` precedes any sample in `early`."""
    cut = np.quantile(ft.times.astype("int64"), frac)
    early = ft.times.astype("int64") <= cut
    return early, ~early


def subset(ft: features.FeatureTable, mask: np.ndarray) -> features.FeatureTable:
    return features.FeatureTable(
        X=ft.X[mask], names=ft.names, y=ft.y[mask], labels=ft.labels[mask], times=ft.times[mask],
        event_ids=ft.event_ids[mask], campaigns=ft.campaigns[mask], attack_types=ft.attack_types[mask],
        extra={k: v[mask] for k, v in ft.extra.items()},
    )


def classification(y: np.ndarray, pred: np.ndarray, scores: np.ndarray, labels: np.ndarray) -> dict:
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    faults = labels == "fault"
    return {
        "precision": precision, "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
        "auprc": float(average_precision_score(y, scores)) if y.any() else float("nan"),
        "fault_flag_rate": float(pred[faults].mean()) if faults.any() else 0.0,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


def detection_delay(ft: features.FeatureTable, pred: np.ndarray) -> dict:
    """Per attack campaign: seconds from the first attack event to the first
    detected one. Undetected campaigns are counted, not averaged in."""
    delays, missed = [], 0
    for cid in np.unique(ft.campaigns[ft.campaigns != ""]):
        m = ft.campaigns == cid
        t = ft.times[m].astype("int64")
        hit = pred[m] == 1
        if hit.any():
            delays.append(float(t[hit].min() - t.min()))
        else:
            missed += 1
    n = len(delays) + missed
    return {
        "campaigns": n,
        "campaign_detection_rate": len(delays) / n if n else 0.0,
        "mean_delay_s": float(np.mean(delays)) if delays else float("nan"),
        "median_delay_s": float(np.median(delays)) if delays else float("nan"),
    }


def per_attack_recall(ft: features.FeatureTable, pred: np.ndarray) -> dict:
    out = {}
    for kind in np.unique(ft.attack_types[ft.attack_types != ""]):
        m = ft.attack_types == kind
        out[str(kind)] = float(pred[m].mean())
    return out


def geodesic_error(ft: features.FeatureTable) -> dict:
    out = {}
    for src in np.unique(ft.extra["loc_source"]):
        e = ft.extra["geo_error_m"][ft.extra["loc_source"] == src]
        out[str(src)] = {"n": int(len(e)), "mean_m": float(e.mean()), "median_m": float(np.median(e)),
                         "p95_m": float(np.quantile(e, 0.95))}
    return out


def geofence_error(ft: features.FeatureTable, p_min: float = 0.01) -> dict:
    """Classification error of 'inside the station geofence' decisions,
    against ground truth from the true (hidden) position."""
    truth = ft.extra["true_dist_m"] <= ft.extra["fence_m"]
    naive = geodesy.naive_inside(ft.extra["dist_m"], ft.extra["fence_m"])
    p = ft.column("p_inside")
    out = {}
    for name, pred in (("naive_point", naive), ("probabilistic_p0.5", p >= 0.5),
                       (f"probabilistic_pmin{p_min}", p >= p_min)):
        out[name] = {
            "error_rate": float((pred != truth).mean()),
            "false_outside_rate": float((~pred & truth).sum() / max(truth.sum(), 1)),
            "false_inside_rate": float((pred & ~truth).sum() / max((~truth).sum(), 1)),
        }
    return out


def run_ladder(seed: int, duration_h: float = 48.0, target_fpr: float = 0.02,
               models_to_run: tuple[str, ...] = models.LADDER, **scenario_kw) -> dict:
    """Train on scenario seed+offset (temporal train/val split), test on seed."""
    train_scn = generate(ScenarioConfig(seed=seed + TRAIN_SEED_OFFSET, duration_h=duration_h, **scenario_kw))
    test_scn = generate(ScenarioConfig(seed=seed, duration_h=duration_h, **scenario_kw))
    full_train = features.build(train_scn)
    early, late = split_by_time(full_train, 0.75)
    tr, val = subset(full_train, early), subset(full_train, late)
    test = features.build(test_scn)
    out = {"seed": seed, "n_train": int(early.sum()), "n_val": int(late.sum()), "n_test": len(test.y),
           "test_counts": test_scn.counts(), "scenario_digest": test_scn.digest(), "models": {},
           "geodesic_error": geodesic_error(test), "geofence_error": geofence_error(test)}
    for name in models_to_run:
        det = models.train(name, tr, val, seed=seed, target_fpr=target_fpr)
        s = det.scores(test)
        pred = (s >= det.threshold).astype(int)
        out["models"][name] = {
            "features": det.features, "threshold": det.threshold,
            **classification(test.y, pred, s, test.labels),
            **detection_delay(test, pred),
            "per_attack_recall": per_attack_recall(test, pred),
        }
    return out
