"""Experimental binary XGBoost with a capture/class group-loss objective.

The model uses exact first derivatives and a diagonal second-derivative
approximation. It is not the desktop multiclass model or a novel-DRO claim.
"""
import numpy as np
import xgboost as xgb
from scipy.special import expit, logsumexp


def group_objective(margins, labels, group_index, beta=2.0):
    """Return scaled loss, gradient, diagonal Hessian, group loss and weights.

    Groups must be contiguous integer indices starting at zero. Scaling by n
    keeps gradients comparable with XGBoost's usual sum-of-losses convention.
    The full Hessian has cross-row terms, which this function does not return.
    """
    margins = np.asarray(margins, dtype=float)
    labels = np.asarray(labels, dtype=float)
    group_index = np.asarray(group_index)
    if (margins.ndim != 1 or len(margins) == 0 or labels.shape != margins.shape
            or group_index.shape != margins.shape or not np.isfinite(margins).all()
            or not np.isin(labels, (0, 1)).all() or beta < 0 or not np.isfinite(beta)):
        raise ValueError('Expected aligned finite binary inputs and nonnegative beta')
    if group_index.dtype.kind not in 'iu' or np.any(group_index < 0):
        raise ValueError('Group indices must be nonnegative integers')
    group_count = int(group_index.max()) + 1
    counts = np.bincount(group_index, minlength=group_count)
    if np.any(counts == 0):
        raise ValueError('Group indices must be contiguous and present')
    per_row = np.logaddexp(0., margins) - labels*margins
    losses = np.bincount(group_index, weights=per_row, minlength=group_count)/counts
    if beta == 0:
        q = np.full(group_count, 1/group_count)
        value = float(np.mean(losses))
    else:
        logits = beta*losses
        q = np.exp(logits-logsumexp(logits))
        value = float((logsumexp(logits)-np.log(group_count))/beta)
    prob = expit(margins)
    n = len(margins); row_q = q[group_index]; row_n = counts[group_index]
    grad = n*row_q/row_n*(prob-labels)
    hess_diag = n*(row_q/row_n*prob*(1-prob)
                  + beta*row_q*(1-row_q)/row_n**2*(prob-labels)**2)
    return n*value, grad, hess_diag, losses, q


class GroupLossXGBoost:
    """Binary boosted trees reweight capture/class losses at every round."""
    def __init__(self, rounds=40, max_depth=4, learning_rate=.1, beta=2., seed=42):
        self.rounds = rounds; self.max_depth = max_depth; self.learning_rate = learning_rate
        self.beta = beta; self.seed = seed

    def fit(self, x, y, groups):
        x = np.asarray(x, dtype=float); y = np.asarray(y, dtype=int); groups = np.asarray(groups)
        if (x.ndim != 2 or len(x) == 0 or len(x) != len(y) or len(y) != len(groups)
                or not np.isfinite(x).all() or set(np.unique(y)) != {0, 1}):
            raise ValueError('Expected aligned finite features, capture IDs, and both classes')
        if self.rounds < 1 or self.beta < 0 or not np.isfinite(self.beta):
            raise ValueError('Invalid boosting configuration')
        keys = [(str(g), int(label)) for g, label in zip(groups, y)]
        unique_keys = sorted(set(keys)); key_to_index = {key: i for i, key in enumerate(unique_keys)}
        indices = np.array([key_to_index[key] for key in keys], dtype=int)
        self.groups_ = unique_keys; self.n_features_in_ = x.shape[1]; self.classes_ = np.array([0, 1])
        matrix = xgb.DMatrix(x, label=y)
        def objective(pred, dtrain):
            _, grad, hess, _, _ = group_objective(pred, dtrain.get_label(), indices, self.beta)
            return grad, np.maximum(hess, 1e-8)
        params = {'objective': 'binary:logistic', 'max_depth': self.max_depth,
                  'eta': self.learning_rate, 'seed': self.seed, 'nthread': 1,
                  'tree_method': 'hist', 'base_score': .5, 'disable_default_eval_metric': 1}
        self.booster_ = xgb.train(params, matrix, num_boost_round=self.rounds, obj=objective)
        _, _, _, losses, weights = group_objective(self.booster_.predict(matrix, output_margin=True), y, indices, self.beta)
        self.final_group_losses_ = losses.tolist(); self.final_group_weights_ = weights.tolist()
        return self

    def predict_proba(self, x):
        x = np.asarray(x, dtype=float)
        if x.ndim != 2 or x.shape[1] != self.n_features_in_ or not np.isfinite(x).all():
            raise ValueError('Expected finite features with the training feature count')
        probabilities = expit(self.booster_.predict(xgb.DMatrix(x), output_margin=True))
        return np.column_stack([1-probabilities, probabilities])
