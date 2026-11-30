import numpy as np
import pytest
from research.robust_capture_forest import RobustCaptureForest, balanced_bootstrap, robust_score


def test_bootstrap_balances_classes_and_is_seeded():
    y=np.array([0]*15+[1]*5);g=np.array(['a','b']*10)
    a=balanced_bootstrap(g,y,np.random.default_rng(42),len(y))
    b=balanced_bootstrap(g,y,np.random.default_rng(42),len(y))
    assert np.array_equal(a,b) and np.sum(y[a]==0)==10 and np.sum(y[a]==1)==10


def test_duplicate_bootstrap_records_do_not_fabricate_support():
    y=np.array([0,0,1,1]*2);groups=np.array(['a']*4+['b']*4)
    mask=np.array([0,0,1,1]*2,dtype=bool);ids=np.array([0,0,1,1,2,2,3,3])
    score,support=robust_score(y,groups,mask,ids,min_class=2,min_branch=1)
    assert support==0


def test_robust_forest_predicts_and_is_reproducible():
    rng=np.random.default_rng(1);x=rng.normal(size=(120,4));y=(x[:,0]>0).astype(int);groups=np.array(['a','b']*60)
    a=RobustCaptureForest(trees=2,max_depth=2,min_leaf=5,seed=10).fit(x,y,groups)
    b=RobustCaptureForest(trees=2,max_depth=2,min_leaf=5,seed=10).fit(x,y,groups)
    assert np.allclose(a.predict_proba(x),b.predict_proba(x))
    assert np.allclose(a.predict_proba(x).sum(axis=1),1)
    with pytest.raises(ValueError):a.fit(x,np.zeros(120),groups)


def test_consistent_capture_separation_improves_candidate_split_score():
    labels=np.array([0,0,1,1]*2);groups=np.array(['a']*4+['b']*4);ids=np.arange(8)
    mask=np.array([False,False,True,True]*2)
    pooled,_=robust_score(labels,groups,mask,ids,margin_weight=0,variance_penalty=0,support_penalty=0,min_class=1,min_branch=1)
    improved,support=robust_score(labels,groups,mask,ids,margin_weight=.1,variance_penalty=0,support_penalty=0,min_class=1,min_branch=1)
    assert support==2 and improved>pooled


def test_development_subset_caps_each_original_label():
    pytest.importorskip('torch')
    import pandas as pd
    from research.evaluate_robust_forest import development_subset
    x=pd.DataFrame({'capture':['a']*5+['b']*5,'Label':['Benign']*3+['Attack']*2+['Benign']*5})
    chosen=development_subset(x,limit=2,seed=42)
    assert chosen.groupby(['capture','Label']).size().max()==2
    assert len(chosen)==6
