"""Research detector that flags if either frozen branch exceeds its threshold."""
import numpy as np


def union_decision(supervised, anomaly, supervised_threshold, anomaly_threshold):
    supervised = np.asarray(supervised, dtype=float); anomaly = np.asarray(anomaly, dtype=float)
    if (supervised.shape != anomaly.shape or supervised.ndim != 1
            or not np.isfinite(supervised).all() or not np.isfinite(anomaly).all()
            or not np.isfinite(supervised_threshold) or not np.isfinite(anomaly_threshold)):
        raise ValueError('Expected aligned finite scores and finite thresholds')
    return (supervised >= supervised_threshold) | (anomaly >= anomaly_threshold)


class XGBAnomalyUnion:
    """Combine fitted detector branches; output binary decisions, not probabilities."""
    def __init__(self, detector, supervised_threshold, anomaly_threshold):
        self.detector = detector
        self.supervised_threshold = float(supervised_threshold)
        self.anomaly_threshold = float(anomaly_threshold)
        self.n_features_in_ = detector.n_features_in_
        self.classes_ = np.array([0, 1])

    def predict_proba(self, x):
        supervised, anomaly = self.detector.score_components(x)
        flagged = union_decision(supervised, anomaly, self.supervised_threshold, self.anomaly_threshold).astype(float)
        # Compatibility interface only; 0/1 are decisions, NOT probabilities.
        return np.column_stack([1-flagged, flagged])
