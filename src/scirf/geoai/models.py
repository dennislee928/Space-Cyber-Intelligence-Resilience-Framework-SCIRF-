"""RQ1 model ladder.

  rule                 fixed telemetry thresholds (no learning, no geography)
  iforest_base         unsupervised IsolationForest on BASE features
  ml_base              gradient boosting on BASE features
  ml_geo               + spatiotemporal features
  ml_geo_uncertainty   + location-uncertainty features

Supervised models are trained on a separate training scenario; decision
thresholds are calibrated on a temporally later validation slice to a target
false-positive rate, never on test data.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest

from .features import BASE, FEATURE_SETS, FeatureTable

LADDER = ("rule", "iforest_base", "ml_base", "ml_geo", "ml_geo_uncertainty")


def rule_scores(ft: FeatureTable) -> np.ndarray:
    """Count of violated fixed thresholds, scaled to [0, 1]."""
    checks = [
        ft.column("batteryLevel") < 30,
        ft.column("temperature") > 45,
        ft.column("cpuUsage") > 90,
        ft.column("status_code") >= 2,
    ]
    return np.mean(checks, axis=0)


@dataclass
class Detector:
    name: str
    features: list[str] = field(default_factory=list)
    model: object | None = None
    threshold: float = 0.5

    def scores(self, ft: FeatureTable) -> np.ndarray:
        if self.name == "rule":
            return rule_scores(ft)
        X = ft.select(self.features)
        if self.name == "iforest_base":
            return -self.model.score_samples(X)
        return self.model.predict_proba(X)[:, 1]

    def predict(self, ft: FeatureTable) -> np.ndarray:
        return (self.scores(ft) >= self.threshold).astype(int)


def threshold_for_fpr(scores: np.ndarray, y: np.ndarray, target_fpr: float) -> float:
    """Smallest threshold whose FPR on negatives is <= target."""
    neg = np.sort(scores[y == 0])
    if len(neg) == 0:
        return 0.5
    k = int(np.floor(target_fpr * len(neg)))
    # scores strictly above the (n-k)th negative are flagged
    idx = max(len(neg) - k - 1, 0)
    return float(np.nextafter(neg[idx], np.inf))


def train(name: str, train_ft: FeatureTable, val_ft: FeatureTable, seed: int, target_fpr: float = 0.02) -> Detector:
    if name not in LADDER:
        raise ValueError(f"unknown model {name!r}; ladder: {LADDER}")
    det = Detector(name, features=list(FEATURE_SETS.get(name, BASE)))
    if name == "rule":
        det.threshold = 0.25  # any single violated threshold
        return det
    X = train_ft.select(det.features)
    if name == "iforest_base":
        det.model = IsolationForest(n_estimators=300, contamination="auto", random_state=seed).fit(
            X[train_ft.y == 0])
    else:
        det.model = HistGradientBoostingClassifier(
            max_iter=300, learning_rate=0.06, max_leaf_nodes=31, l2_regularization=1.0,
            class_weight="balanced", random_state=seed,
        ).fit(X, train_ft.y)
    det.threshold = threshold_for_fpr(det.scores(val_ft), val_ft.y, target_fpr)
    return det
