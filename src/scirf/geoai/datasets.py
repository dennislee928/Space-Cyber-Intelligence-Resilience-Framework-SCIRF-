"""Public satellite-telemetry datasets for the no-geo baseline (RQ1 M-a/M-b).

Neither dataset carries ground-station geometry, so only the non-geospatial
rungs of the ladder apply; GeoAI rungs run on the controlled space-geo
scenarios (methodology §6.2).

  opssat   OPSSAT-AD (Scientific Data, 2025; doi:10.1038/s41597-025-05035-3).
           Expected: a CSV of per-segment features with a binary ``anomaly``
           column and a ``train`` (1/0) split column.
  esa-adb  ESA-ADB (arXiv:2406.17826). Expected: a preprocessed CSV with a
           binary ``label`` column, rows in time order (split 70/30 by time).

Download the data yourself from the sources cited in the papers; record its
SHA-256 in research/datasets/MANIFEST.md. Nothing is fetched automatically.
"""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import average_precision_score

from .models import threshold_for_fpr

DEFAULTS = {"opssat": {"label": "anomaly", "split": "train"}, "esa-adb": {"label": "label", "split": None}}
ID_LIKE = {"segment", "channel", "timestamp", "time", "id", "sampling"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


SOURCES = {
    "opssat": {"name": "OPSSAT-AD", "doi": "10.5281/zenodo.15108715", "license": "CC BY 4.0",
               "file": "dataset.csv", "md5": "5246fdc5e4630a4cecbf7fb6bc8b795e",
               "url": "https://zenodo.org/records/15108715/files/dataset.csv"},
    "esa-adb": {"name": "ESA Anomaly Dataset (ESA-ADB)", "doi": "10.5281/zenodo.12528696",
                "license": "not stated on the Zenodo record",
                "files": {"ESA-Mission1.zip": "3.8 GB", "ESA-Mission2.zip": "4.1 GB", "ESA-Mission3.zip": "3.7 GB"},
                "note": "raw multivariate time series + anomaly intervals; needs windowing to the "
                        "segment-level CSV this loader reads (not implemented)"},
}


def load_csv(path: Path, label_col: str, split_col: str | None):
    with Path(path).open(newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise ValueError(f"{path}: empty")
    cols = [c for c in rows[0] if c not in {label_col, split_col} and c.lower() not in ID_LIKE]
    numeric = []
    for c in cols:
        try:
            [float(r[c]) for r in rows[:50] if r[c] != ""]
            numeric.append(c)
        except ValueError:
            continue
    X = np.array([[float(r[c]) if r[c] not in ("", "nan") else np.nan for c in numeric] for r in rows])
    y = np.array([int(float(r[label_col])) for r in rows])
    split = np.array([int(float(r[split_col])) for r in rows]) if split_col else None
    return X, y, split, numeric


def _metrics(y, s, thr):
    pred = (s >= thr).astype(int)
    tp, fp = int(((pred == 1) & (y == 1)).sum()), int(((pred == 1) & (y == 0)).sum())
    fn, tn = int(((pred == 0) & (y == 1)).sum()), int(((pred == 0) & (y == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
            "fpr": fp / (fp + tn) if fp + tn else 0.0, "auprc": float(average_precision_score(y, s))}


def evaluate_public(path: Path, dataset: str, label_col: str | None = None, split_col: str | None = None,
                    seed: int = 0, target_fpr: float = 0.02) -> dict:
    d = DEFAULTS[dataset]
    label_col = label_col or d["label"]
    split_col = split_col if split_col is not None else d["split"]
    X, y, split, names = load_csv(path, label_col, split_col)
    X = np.nan_to_num(X, nan=np.nanmedian(X, axis=0))
    if split is not None:
        train, test = split == 1, split == 0
    else:
        cut = int(len(y) * 0.7)
        train, test = np.zeros(len(y), bool), np.zeros(len(y), bool)
        train[:cut], test[cut:] = True, True
    tr_idx = np.flatnonzero(train)
    val_idx = tr_idx[int(len(tr_idx) * 0.75):]  # later part of training data for threshold calibration
    fit_idx = tr_idx[: int(len(tr_idx) * 0.75)]
    out = {"dataset": dataset, "file_sha256": sha256(path), "n_train": int(len(fit_idx)), "n_val": int(len(val_idx)),
           "n_test": int(test.sum()), "features": names, "models": {}}
    hgb = HistGradientBoostingClassifier(max_iter=300, class_weight="balanced", random_state=seed)
    hgb.fit(X[fit_idx], y[fit_idx])
    thr = threshold_for_fpr(hgb.predict_proba(X[val_idx])[:, 1], y[val_idx], target_fpr)
    out["models"]["ml_base"] = {"threshold": thr, **_metrics(y[test], hgb.predict_proba(X[test])[:, 1], thr)}
    iso = IsolationForest(n_estimators=300, random_state=seed).fit(X[fit_idx][y[fit_idx] == 0])
    thr = threshold_for_fpr(-iso.score_samples(X[val_idx]), y[val_idx], target_fpr)
    out["models"]["iforest_base"] = {"threshold": thr, **_metrics(y[test], -iso.score_samples(X[test]), thr)}
    return out
