"""Experimental maximin class-separation forest; empirical node guarantee only."""
import numpy as np

from research.capture_forest import Node, gain, gini
from research.robust_capture_forest import RobustCaptureForest


def separation_score(y, groups, left, ids, required_groups, min_class):
    """Maximum worst-group signed class separation; None if support is inadequate.

    Rates use the bootstrap occurrences at this node; support counts distinct
    original row IDs. This is an empirical score, not a population certificate.
    """
    deltas = []
    for group in required_groups:
        at = groups == group
        pos = at & (y == 1)
        neg = at & (y == 0)
        if len(np.unique(ids[pos])) < min_class or len(np.unique(ids[neg])) < min_class:
            return None
        deltas.append(float(np.mean(left[pos]) - np.mean(left[neg])))
    if not deltas:
        return None
    return max(min(deltas), min(-np.asarray(deltas)))


class MinimaxSeparationForest(RobustCaptureForest):
    """Balanced-bootstrap trees with maximin capture separation split rule.

    Requiring all training groups at every node often stops growth early.
    Guarantees apply only to the bootstrapped samples at each selected node.
    """
    def __init__(self, trees=8, max_depth=5, min_leaf=20, thresholds=7, seed=42, min_class=3):
        super().__init__(trees=trees, max_depth=max_depth, min_leaf=min_leaf,
                         thresholds=thresholds, seed=seed, min_class=min_class)

    def fit(self, x, y, groups):
        self.required_groups_ = np.unique(np.asarray(groups))
        if len(self.required_groups_) < 2:
            raise ValueError('At least two capture groups are required')
        return super().fit(x, y, groups)

    def _grow_robust(self, x, y, groups, ids, depth, rng):
        node = Node(float(y.mean()))
        if depth >= self.max_depth or len(y) < 2*self.min_leaf or gini(y) == 0:
            return node
        # Unsupported nodes become leaves, rather than silently dropping groups.
        if separation_score(y, groups, np.ones(len(y), dtype=bool), ids,
                            self.required_groups_, self.min_class) is None:
            return node
        features = rng.choice(x.shape[1], size=max(1, int(np.sqrt(x.shape[1]))), replace=False)
        best_key = (0., 0.); best = None
        for feature in features:
            values = x[:, feature]
            for cut in np.unique(np.quantile(values, np.linspace(0, 1, self.thresholds+2)[1:-1])):
                left = values <= cut
                if left.sum() < self.min_leaf or (~left).sum() < self.min_leaf:
                    continue
                score = separation_score(y, groups, left, ids, self.required_groups_, self.min_class)
                if score is None or score <= 0:
                    continue
                key = (score, gain(y, left))
                if key > best_key:
                    best_key = key; best = (int(feature), float(cut), left)
        if best is None:
            return node
        feature, cut, left = best
        self.split_count_ += 1; self.supported_split_count_ += 1
        node.feature = feature; node.threshold = cut
        node.left = self._grow_robust(x[left], y[left], groups[left], ids[left], depth+1, rng)
        node.right = self._grow_robust(x[~left], y[~left], groups[~left], ids[~left], depth+1, rng)
        return node
