import numpy as np
import pytest

from research.minimax_separation_forest import MinimaxSeparationForest, separation_score


def test_score_bounds_every_same_weight_mixture_and_selects_direction():
    # Per-capture differences are 0.5 and 1.0.
    y = np.array([1, 1, 0, 0] * 2)
    groups = np.array(['a'] * 4 + ['b'] * 4)
    left = np.array([1, 1, 1, 0, 1, 1, 0, 0], dtype=bool)
    score = separation_score(y, groups, left, np.arange(8), ['a', 'b'], 2)
    assert score == pytest.approx(.5)
    for weight in np.linspace(0, 1, 21):
        assert weight * .5 + (1-weight) * 1. >= score
    assert separation_score(y, groups, ~left, np.arange(8), ['a', 'b'], 2) == score


def test_bootstrap_duplicates_do_not_create_support():
    y = np.array([0, 0, 1, 1] * 2)
    groups = np.array(['a']*4 + ['b']*4)
    ids = np.array([0, 0, 1, 1, 2, 2, 3, 3])
    assert separation_score(y, groups, np.array([0, 1]*4, dtype=bool), ids, ['a', 'b'], 2) is None


def test_forest_is_deterministic_and_produces_valid_scores():
    rng = np.random.default_rng(21)
    y = np.tile(np.array([0, 1]), 120)
    groups = np.repeat(['a', 'b'], 120)
    x = (y + rng.normal(0, .15, len(y)))[:, None]
    one = MinimaxSeparationForest(trees=3, min_leaf=3, min_class=2, seed=4).fit(x, y, groups)
    two = MinimaxSeparationForest(trees=3, min_leaf=3, min_class=2, seed=4).fit(x, y, groups)
    assert one.split_count_ > 0
    np.testing.assert_allclose(one.predict_proba(x), two.predict_proba(x))
    assert np.all((one.predict_proba(x) >= 0) & (one.predict_proba(x) <= 1))
