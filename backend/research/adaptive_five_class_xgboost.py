"""Capture-aware five-class XGBoost prototype; not a validated app model."""
from __future__ import annotations
import numpy as np
import xgboost as xgb

CLASSES = ('Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance')


def softmax(z):
    z = np.asarray(z, dtype=np.float64)
    if z.ndim != 2 or z.shape[1] != 5 or not np.isfinite(z).all():
        raise ValueError('Expected finite margins with shape (rows, 5)')
    e = np.exp(z - z.max(axis=1, keepdims=True))
    return e / e.sum(axis=1, keepdims=True)


class AdaptiveGroupObjective:
    """Smooth group loss; Hessian is an upper bound for fixed group weights only.

    Group = capture/session and class. Prior class masses are equal except for
    benign_prior. Within each class, mass is shared across observed groups.
    Row weights average one; changing this scale changes XGBoost regularization.
    Capture and label validity and train/test independence are caller duties.
    """
    def __init__(self, labels, capture_ids, tau=1.0, benign_prior=1.0, adaptive_fraction=1.0):
        y = np.asarray(labels)
        captures = np.asarray(capture_ids, dtype=object)
        if y.ndim != 1 or not len(y) or captures.shape != y.shape:
            raise ValueError('One label and capture ID required per row')
        if not np.issubdtype(y.dtype, np.integer) or set(y.tolist()) != set(range(5)):
            raise ValueError('Training must contain all five integer classes 0..4')
        if any(not isinstance(v, str) or not v.strip() for v in captures):
            raise ValueError('Capture/session identifiers must be nonempty strings')
        if not np.isfinite(tau) or tau <= 0 or not np.isfinite(benign_prior) or benign_prior <= 0:
            raise ValueError('tau and benign_prior must be finite and positive')
        if not np.isfinite(adaptive_fraction) or not 0 <= adaptive_fraction <= 1:
            raise ValueError('adaptive_fraction must be between zero and one')
        self.labels = y.astype(np.int64)
        self.tau = float(tau)
        self.adaptive_fraction = float(adaptive_fraction)
        keys = [(c, int(label)) for c, label in zip(captures, self.labels)]
        self.group_keys = sorted(set(keys))
        index = {key: j for j, key in enumerate(self.group_keys)}
        self.groups = np.array([index[key] for key in keys], dtype=np.int64)
        self.counts = np.bincount(self.groups).astype(float)
        classes = np.array([key[1] for key in self.group_keys])
        group_counts = np.bincount(classes, minlength=5)
        class_mass = np.array([float(benign_prior), 1., 1., 1., 1.])
        class_mass /= class_mass.sum()
        self.prior = class_mass[classes] / group_counts[classes]

    def risk_and_weights(self, margins):
        p = softmax(margins)
        if len(p) != len(self.labels): raise ValueError('Training row count mismatch')
        z = np.asarray(margins, dtype=np.float64)
        maximum = z.max(axis=1)
        losses = maximum + np.log(np.exp(z - maximum[:, None]).sum(axis=1)) - z[np.arange(len(z)), self.labels]
        group_loss = np.bincount(self.groups, weights=losses, minlength=len(self.counts)) / self.counts
        logits = np.log(self.prior) + group_loss / self.tau
        top = logits.max()
        q = np.exp(logits - top); q /= q.sum()
        risk = len(z) * self.tau * (top + np.log(np.exp(logits - top).sum()))
        fraction = self.adaptive_fraction
        risk = fraction * risk + (1.0 - fraction) * losses.sum()
        weights = fraction * len(z) * q[self.groups] / self.counts[self.groups] + (1.0 - fraction)
        return float(risk), weights, q

    def derivatives(self, margins):
        p = softmax(margins)
        _, weights, _ = self.risk_and_weights(margins)
        gradient = p.copy()
        gradient[np.arange(len(p)), self.labels] -= 1.
        gradient *= weights[:, None]
        hessian = weights[:, None] * np.maximum(2. * p * (1. - p), 1e-12)
        return gradient, hessian

    def __call__(self, predictions, data):
        if not np.array_equal(data.get_label(), self.labels):
            raise ValueError('Objective requires ordered training rows')
        return self.derivatives(predictions)


def train_adaptive(features, labels, capture_ids, *, tau=1.0, benign_prior=1.0, adaptive_fraction=1.0,
                   rounds=80, max_depth=5, learning_rate=0.06, seed=42, nthread=1):
    """Train with already preprocessed training rows only; return native Booster."""
    x = np.asarray(features, dtype=np.float32)
    if x.ndim != 2 or x.shape[1] != 76 or not np.isfinite(x).all():
        raise ValueError('Expected finite preprocessed matrix with 76 features')
    if not isinstance(rounds, int) or rounds < 1: raise ValueError('rounds must be positive')
    obj = AdaptiveGroupObjective(labels, capture_ids, tau=tau, benign_prior=benign_prior, adaptive_fraction=adaptive_fraction)
    if len(x) != len(obj.labels): raise ValueError('Feature and label row counts differ')
    data = xgb.DMatrix(x, label=obj.labels, nthread=nthread)
    params = {'objective': 'multi:softprob', 'num_class': 5, 'tree_method': 'hist',
              'max_depth': max_depth, 'eta': learning_rate, 'seed': seed, 'nthread': nthread}
    return xgb.train(params, data, num_boost_round=rounds, obj=obj)
