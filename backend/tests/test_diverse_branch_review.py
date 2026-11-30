import numpy as np
import pytest
from research.diverse_branch_review import select_diverse_review


def test_quota_selects_both_rankings_and_caps_workload():
    sup = np.arange(10); anomaly = np.arange(10)[::-1]
    a, b, selected = select_diverse_review(sup, anomaly, .2, .2)
    assert set(np.flatnonzero(a)) == {8, 9}
    assert set(np.flatnonzero(b)) == {0, 1}
    assert selected.sum() == 4
    _, _, overlap = select_diverse_review(sup, sup, .2, .2)
    assert overlap.sum() == 2


def test_rejects_invalid_budgets_or_misaligned_scores():
    with pytest.raises(ValueError): select_diverse_review([1], [1], .6, .5)
    with pytest.raises(ValueError): select_diverse_review([1, 2], [1], .1, .1)
