"""Experimental gain-plus-minimum-capture-separation forest."""
import numpy as np

from research.capture_forest import Node, gain, gini
from research.robust_capture_forest import RobustCaptureForest
from research.minimax_separation_forest import separation_score


class HybridSeparationForest(RobustCaptureForest):
    """Add a nonnegative supported-group separation reward to pooled Gini gain.

    Unsupported nodes fall back to ordinary Gini. The local mixture property
    applies only to supported groups and only when the score is positive.
    """
    def __init__(self, trees=8, max_depth=5, min_leaf=20, thresholds=7,
                 seed=42, min_class=3, separation_weight=.1):
        super().__init__(trees=trees, max_depth=max_depth, min_leaf=min_leaf,
                         thresholds=thresholds, seed=seed, min_class=min_class)
        if separation_weight < 0:
            raise ValueError('separation_weight must be nonnegative')
        self.separation_weight = separation_weight

    def _grow_robust(self, x, y, groups, ids, depth, rng):
        node = Node(float(y.mean()))
        if depth >= self.max_depth or len(y) < 2*self.min_leaf or gini(y) == 0:
            return node
        supported = []
        for group in np.unique(groups):
            at = groups == group
            if (len(np.unique(ids[at & (y == 0)])) >= self.min_class and
                    len(np.unique(ids[at & (y == 1)])) >= self.min_class):
                supported.append(group)
        features = rng.choice(x.shape[1], size=max(1, int(np.sqrt(x.shape[1]))), replace=False)
        best_score = 0.; best = None
        for feature in features:
            values = x[:, feature]
            for cut in np.unique(np.quantile(values, np.linspace(0, 1, self.thresholds+2)[1:-1])):
                left = values <= cut
                if left.sum() < self.min_leaf or (~left).sum() < self.min_leaf:
                    continue
                separation = (separation_score(y, groups, left, ids, supported, self.min_class)
                              if len(supported) >= 2 else None)
                score = gain(y, left) + self.separation_weight * max(0., separation or 0.)
                if score > best_score + 1e-12:
                    best_score = score; best = (int(feature), float(cut), left, separation)
        if best is None:
            return node
        feature, cut, left, separation = best
        self.split_count_ += 1
        if separation is not None:
            self.supported_split_count_ += 1
        node.feature = feature; node.threshold = cut
        node.left = self._grow_robust(x[left], y[left], groups[left], ids[left], depth+1, rng)
        node.right = self._grow_robust(x[~left], y[~left], groups[~left], ids[~left], depth+1, rng)
        return node
