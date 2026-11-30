import numpy as np
import pytest
from research.capture_forest import CaptureForest, gini, gain, split_score


def test_gini_gain_and_capture_penalty():
    # Capture A separates perfectly; capture B's classes are evenly mixed.
    y=np.array([0,0,1,1, 0,1,0,1])
    groups=np.array(['a']*4+['b']*4)
    mask=np.array([True,True,False,False, True,True,False,False])
    assert gini(y)==.5
    pooled=gain(y,mask)
    score,support=split_score(y,groups,mask,variance_penalty=.5,support_penalty=0,min_class=1,min_branch=1)
    assert support==2
    assert score < pooled


def test_insufficient_capture_support_falls_back_to_pooled_gain():
    y=np.array([0,0,1,1, 0,0,0,0]); groups=np.array(['a']*4+['b']*4)
    mask=np.array([True,True,False,False, True,True,False,False])
    score,support=split_score(y,groups,mask,min_class=1,min_branch=1)
    assert support==1
    assert score==gain(y,mask)


def test_forest_reproducible_probabilities_and_serialization(tmp_path):
    import joblib
    rng=np.random.default_rng(8); x=rng.normal(size=(120,4)); y=(x[:,0]+.2*x[:,1]>0).astype(int)
    groups=np.array(['a','b']*60)
    a=CaptureForest(trees=3,max_depth=3,min_leaf=4,seed=4).fit(x,y,groups)
    b=CaptureForest(trees=3,max_depth=3,min_leaf=4,seed=4).fit(x,y,groups)
    p=a.predict_proba(x)
    assert np.allclose(p,b.predict_proba(x))
    assert np.allclose(p.sum(axis=1),1)
    assert np.all((p>=0)&(p<=1))
    path=tmp_path/'model.joblib';joblib.dump(a,path)
    assert np.allclose(p,joblib.load(path).predict_proba(x))
    with pytest.raises(ValueError): a.predict_proba(np.zeros((2,3)))


def test_invalid_training_inputs_rejected():
    with pytest.raises(ValueError):CaptureForest(trees=0).fit([[0],[1]],[0,1],['a','b'])
    with pytest.raises(ValueError):CaptureForest().fit([[0],[1]],[0,0],['a','b'])


def test_threshold_selection_obeys_false_positive_cap():
    from research.tune_capture_forest import choose_threshold
    y=np.array([0,0,1,1]);p=np.array([.1,.4,.7,.8]);groups=np.array(['a']*4)
    threshold, grid=choose_threshold(y,p,groups)
    assert threshold is not None
    assert next(v for v in grid if v['threshold']==threshold)['false_positive_rate']<=.05
    threshold, _=choose_threshold(y,np.ones(4),groups)
    assert threshold is None


def test_ensemble_predict_uses_saved_threshold():
    import pandas as pd
    from sklearn.impute import SimpleImputer
    from research.predict_capture_forest import predict
    x=np.array([[0.],[0.1],[1.],[1.1],[0.2],[0.9]])
    y=np.array([0,0,1,1,0,1]);g=np.array(['a','b','a','b','a','b'])
    imputer=SimpleImputer().fit(pd.DataFrame(x,columns=['feature']))
    model=CaptureForest(trees=2,max_depth=2,min_leaf=1).fit(x,y,g)
    artifact={'features':['feature'],'imputer':imputer,'models':[model],'threshold':.5}
    result=predict(artifact,pd.DataFrame(x,columns=['feature']))
    assert len(result)==6 and set(result.columns)=={'row_index','attack_score','prediction'}
    with pytest.raises(ValueError, match='Missing required'):predict(artifact,pd.DataFrame({'other':[1]}))
