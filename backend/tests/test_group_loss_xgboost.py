import numpy as np
import pytest

from research.group_loss_xgboost import GroupLossXGBoost, group_objective


@pytest.mark.parametrize('beta', [0., 2.])
def test_gradient_and_hessian_diagonal_against_finite_differences(beta):
    z = np.array([-.6, .3, .7, -1.1, .2])
    y = np.array([0, 1, 0, 1, 1])
    groups = np.array([0, 0, 1, 1, 1])
    _, gradient, hessian, _, weights = group_objective(z, y, groups, beta)
    step = 1e-5
    for i in range(len(z)):
        offset = np.zeros(len(z)); offset[i] = step
        plus = group_objective(z+offset, y, groups, beta)
        minus = group_objective(z-offset, y, groups, beta)
        assert gradient[i] == pytest.approx((plus[0]-minus[0])/(2*step), rel=1e-6, abs=1e-7)
        assert hessian[i] == pytest.approx((plus[1][i]-minus[1][i])/(2*step), rel=1e-6, abs=1e-7)
    assert sum(weights) == pytest.approx(1.)


def test_harder_group_gets_greater_weight():
    _, _, _, losses, q = group_objective(np.array([-2., -2., 2., 2.]), np.array([0, 0, 0, 0]),
                                          np.array([0, 0, 1, 1]), beta=2.)
    assert losses[1] > losses[0] and q[1] > q[0]


def test_training_predicts_and_is_reproducible():
    rng = np.random.default_rng(7)
    y = np.tile([0, 1], 40); groups = np.repeat(['a', 'b'], 40)
    x = rng.normal(size=(80, 3)) + y[:, None]
    a = GroupLossXGBoost(rounds=5).fit(x, y, groups)
    b = GroupLossXGBoost(rounds=5).fit(x, y, groups)
    probs = a.predict_proba(x)
    np.testing.assert_allclose(probs, b.predict_proba(x))
    np.testing.assert_allclose(probs.sum(axis=1), 1., atol=1e-6)
    assert np.all((probs >= 0) & (probs <= 1))
    assert sum(a.final_group_weights_) == pytest.approx(1.)
