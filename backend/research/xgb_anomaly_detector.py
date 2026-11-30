"""Experimental binary XGBoost plus benign-anomaly score fusion."""
import numpy as np
from sklearn.ensemble import IsolationForest

from research.anomaly_triage import rank_score
from research.group_loss_xgboost import GroupLossXGBoost


class XGBAnomalyDetector:
    """Blend group-loss XGBoost score with an in-sample benign anomaly rank.

    The score is not a probability; this does not establish unknown-attack
    detection. Input preprocessing must be fitted outside on training only.
    """
    def __init__(self, supervised_weight=.5, seed=42):
        if not np.isfinite(supervised_weight) or not 0 <= supervised_weight <= 1:
            raise ValueError('supervised_weight must be in [0, 1]')
        self.supervised_weight = float(supervised_weight); self.seed = seed

    def fit(self, x, y, groups):
        x = np.asarray(x, dtype=float); y = np.asarray(y)
        if x.ndim != 2 or len(x) != len(y) or not len(y) or not np.isfinite(x).all():
            raise ValueError('Expected finite aligned data')
        benign = x[y == 0]
        if len(benign) < 2:
            raise ValueError('Need at least two benign rows')
        self.model_ = GroupLossXGBoost(rounds=40, beta=2., seed=self.seed).fit(x, y, groups)
        self.anomaly_ = IsolationForest(n_estimators=128, max_samples=min(512, len(benign)),
                                        random_state=self.seed, n_jobs=1).fit(benign)
        self.benign_reference_ = np.sort(-self.anomaly_.score_samples(benign))
        self.n_features_in_ = x.shape[1]; self.classes_ = np.array([0, 1])
        return self

    def score_components(self, x):
        x = np.asarray(x, dtype=float)
        if x.ndim != 2 or x.shape[1] != self.n_features_in_ or not np.isfinite(x).all():
            raise ValueError('Expected finite features with the training feature count')
        supervised = self.model_.predict_proba(x)[:, 1]
        anomaly = rank_score(self.benign_reference_, -self.anomaly_.score_samples(x))
        return supervised, anomaly

    def predict_proba(self, x):
        # sklearn-like interface for existing research scoring code. Values are
        # bounded scores, not calibrated class probabilities.
        supervised, anomaly = self.score_components(x)
        score = self.supervised_weight*supervised + (1-self.supervised_weight)*anomaly
        return np.column_stack([1-score, score])
