import numpy as np
import pytest

from research.xgb_anomaly_detector import XGBAnomalyDetector


def test_fusion_returns_weighted_components_and_is_reproducible():
    rng = np.random.default_rng(5)
    y = np.tile([0, 1], 60); groups = np.repeat(['a', 'b'], 60)
    x = rng.normal(size=(len(y), 3)) + y[:, None]*.5
    model = XGBAnomalyDetector(supervised_weight=.25, seed=4).fit(x, y, groups)
    supervised, anomaly = model.score_components(x[:20])
    predicted = model.predict_proba(x[:20])
    np.testing.assert_allclose(predicted[:, 1], .25*supervised + .75*anomaly)
    np.testing.assert_allclose(predicted.sum(axis=1), 1.)
    assert np.all((predicted >= 0) & (predicted <= 1))
    with pytest.raises(ValueError): model.score_components(np.ones((2, 4)))


def test_rejects_invalid_weight_and_data():
    with pytest.raises(ValueError): XGBAnomalyDetector(supervised_weight=1.1)
    with pytest.raises(ValueError): XGBAnomalyDetector().fit(np.ones((2, 2)), [1, 1], ['a', 'a'])
