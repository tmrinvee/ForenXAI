import numpy as np
import pytest
from research.bounded_group_objective import bounded_group_objective
from research.group_loss_xgboost import group_objective


def test_zero_mix_matches_original():
    z=np.array([-.4,.3,1.,-.7]); y=np.array([0,1,1,0]); g=np.array([0,0,1,1])
    for actual, expected in zip(bounded_group_objective(z,y,g,2.,0.),group_objective(z,y,g,2.)):
        np.testing.assert_allclose(actual,expected,rtol=1e-12,atol=1e-12)


def test_gradient_hessian_and_weight_bounds():
    z=np.array([-.4,.3,1.,-.7]); y=np.array([0,1,1,0]); g=np.array([0,0,1,1]); eps=1e-5
    _,grad,hess,_,w=bounded_group_objective(z,y,g,2.,.25)
    assert np.all(w >= .25/2) and np.all(w <= .75+.25/2)
    for i in range(len(z)):
        shift=np.eye(len(z))[i]*eps
        plus=bounded_group_objective(z+shift,y,g,2.,.25); minus=bounded_group_objective(z-shift,y,g,2.,.25)
        assert grad[i] == pytest.approx((plus[0]-minus[0])/(2*eps),abs=1e-7)
        assert hess[i] == pytest.approx((plus[1][i]-minus[1][i])/(2*eps),abs=1e-7)


def test_extreme_finite_margins_and_invalid_groups():
    out=bounded_group_objective([1000.,-1000.],[0,1],np.array([0,1]),beta=2.,floor_mix=.25)
    assert all(np.isfinite(item).all() for item in out)
    with pytest.raises(ValueError): bounded_group_objective([0.,1.],[0,1],np.array([0,2]))
