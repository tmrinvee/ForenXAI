import numpy as np
import pytest
import xgboost as xgb
from research.adaptive_five_class_xgboost import AdaptiveGroupObjective, train_adaptive, softmax


def sample():
    y = np.tile(np.arange(5), 4)
    groups = np.array(['capture-a'] * 10 + ['capture-b'] * 10)
    x = np.random.default_rng(18).normal(size=(20, 76)).astype('float32')
    x[:, :5] += np.eye(5)[y] * 2
    return x, y, groups


@pytest.mark.parametrize('fraction', [0.0, 0.25, 1.0])
def test_gradient_matches_finite_difference(fraction):
    _, y, groups = sample()
    obj = AdaptiveGroupObjective(y, groups, tau=.8, benign_prior=1.4, adaptive_fraction=fraction)
    z = np.random.default_rng(3).normal(size=(len(y), 5))
    grad, hess = obj.derivatives(z)
    assert np.all(hess > 0)
    assert np.isclose(obj.risk_and_weights(z)[1].mean(), 1)
    for i, k in [(0, 0), (1, 3), (12, 4), (19, 1)]:
        d = np.zeros_like(z); d[i, k] = 1e-5
        numeric = (obj.risk_and_weights(z + d)[0] - obj.risk_and_weights(z - d)[0]) / 2e-5
        assert grad[i, k] == pytest.approx(numeric, abs=1e-7)


def test_bad_inputs_rejected():
    x, y, groups = sample()
    with pytest.raises(ValueError): AdaptiveGroupObjective(y, [''] * len(y))
    with pytest.raises(ValueError): AdaptiveGroupObjective(y, groups, tau=0)
    with pytest.raises(ValueError): train_adaptive(x[:, :75], y, groups)


def test_saved_booster_treeshap_and_probabilities(tmp_path):
    import shap
    x, y, groups = sample()
    booster = train_adaptive(x, y, groups, rounds=4)
    path = tmp_path / 'adaptive.ubj'; booster.save_model(path)
    loaded = xgb.Booster(); loaded.load_model(path)
    matrix = xgb.DMatrix(x)
    margins = loaded.predict(matrix, output_margin=True)
    probabilities = loaded.predict(matrix)
    assert margins.shape == probabilities.shape == (len(y), 5)
    np.testing.assert_allclose(probabilities, softmax(margins), atol=1e-6)
    classifier = xgb.XGBClassifier()
    classifier.load_model(path)
    assert classifier.n_features_in_ == 76
    np.testing.assert_array_equal(classifier.classes_, np.arange(5))
    np.testing.assert_allclose(classifier.predict_proba(x), probabilities, atol=1e-6)
    explanation = shap.TreeExplainer(loaded, feature_perturbation='tree_path_dependent', model_output='raw')(x)
    assert explanation.values.shape == (len(y), 76, 5)
    np.testing.assert_allclose(explanation.base_values + explanation.values.sum(axis=1), margins, atol=5e-5, rtol=5e-4)
