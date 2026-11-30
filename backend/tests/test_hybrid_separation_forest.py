import numpy as np
import pytest

from research.hybrid_separation_forest import HybridSeparationForest
from research.robust_capture_forest import RobustCaptureForest


def test_zero_weight_is_balanced_pooled_gini():
    rng = np.random.default_rng(19)
    y = np.tile([0, 1], 100)
    groups = np.repeat(['a', 'b'], 100)
    x = rng.normal(size=(200, 3)) + y[:, None]
    common = dict(trees=3, min_leaf=3, min_class=2, seed=7)
    hybrid = HybridSeparationForest(**common, separation_weight=0).fit(x, y, groups)
    baseline = RobustCaptureForest(**common, margin_weight=0, variance_penalty=0, support_penalty=0).fit(x, y, groups)
    np.testing.assert_allclose(hybrid.predict_proba(x), baseline.predict_proba(x))


def test_invalid_weight_and_determinism():
    with pytest.raises(ValueError):
        HybridSeparationForest(separation_weight=-1)
    rng = np.random.default_rng(7)
    y = np.tile([0, 1], 80)
    groups = np.repeat(['a', 'b'], 80)
    x = rng.normal(size=(160, 2)) + y[:, None]
    a = HybridSeparationForest(trees=2, min_leaf=3, min_class=2).fit(x, y, groups)
    b = HybridSeparationForest(trees=2, min_leaf=3, min_class=2).fit(x, y, groups)
    assert a.split_count_ > 0
    np.testing.assert_allclose(a.predict_proba(x), b.predict_proba(x))
