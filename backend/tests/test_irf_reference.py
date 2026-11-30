import numpy as np
import pytest
from research.irf_reference import IRFReference, changing_rate_penalty


def test_equal_class_changing_rates_are_invariant():
    y=np.array([0,0,1,1,0,0,1,1]);groups=np.array(['a']*4+['b']*4)
    mask=np.array([True,False,True,False,True,False,True,False])
    assert changing_rate_penalty(y,groups,mask)==0
    mask[-1]=True
    assert changing_rate_penalty(y,groups,mask)>0


def test_approximate_irf_train_and_predict():
    rng=np.random.default_rng(10);x=rng.normal(size=(120,3));y=(x[:,0]>0).astype(int);g=np.array(['a','b']*60)
    model=IRFReference(trees=2,max_depth=2,min_leaf=5,penalty_weight=0).fit(x,y,g)
    assert model.split_count_>0
    assert np.allclose(model.predict_proba(x).sum(axis=1),1)
    with pytest.raises(ValueError):IRFReference(penalty_weight=-1).fit(x,y,g)
