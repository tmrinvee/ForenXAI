import numpy as np
import pytest

from research.benign_tail_detector import BenignTailDetector


def test_lower_tail_rarity_and_ties():
    reference = np.array([[0, 2], [0, 2], [1, 2], [2, 2]], dtype=float)
    model = BenignTailDetector().fit(reference)
    np.testing.assert_allclose(model.score(np.array([[-1, 2], [0, 2], [1, 2], [2, 2]])), [1, .5, .25, 0])


def test_invalid_or_constant_reference():
    with pytest.raises(ValueError): BenignTailDetector().fit(np.ones((5, 2)))
    with pytest.raises(ValueError): BenignTailDetector().fit([[np.nan], [1]])
    model = BenignTailDetector().fit([[1], [2]])
    with pytest.raises(ValueError): model.score([[1, 2]])
