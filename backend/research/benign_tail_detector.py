"""Experimental benign-reference marginal lower-tail score for flow features."""
import numpy as np


class BenignTailDetector:
    """Maximum empirical lower-tail rarity across nonconstant training features.

    Uses benign training rows only. This is not a calibrated probability, and
    extreme values may reflect normal traffic, missingness or extractor artifacts.
    """
    def fit(self, x):
        x = np.asarray(x, dtype=float)
        if x.ndim != 2 or len(x) < 2 or not np.isfinite(x).all():
            raise ValueError('Expected finite benign training rows')
        self.n_features_in_ = x.shape[1]
        self.reference_ = [np.sort(x[:, i]) for i in range(x.shape[1])]
        self.active_ = [i for i, values in enumerate(self.reference_) if values[0] != values[-1]]
        if not self.active_:
            raise ValueError('At least one benign feature must vary')
        return self

    def score(self, x):
        x = np.asarray(x, dtype=float)
        if x.ndim != 2 or x.shape[1] != self.n_features_in_ or not np.isfinite(x).all():
            raise ValueError('Expected finite features with the training feature count')
        scores = np.zeros(len(x))
        for i in self.active_:
            ref = self.reference_[i]
            # Strictly lower observations count as more extreme; ties are not
            # treated as rare, reducing false alarms on common zero values.
            lower_tail_rarity = 1. - np.searchsorted(ref, x[:, i], side='right') / len(ref)
            scores = np.maximum(scores, lower_tail_rarity)
        return scores
