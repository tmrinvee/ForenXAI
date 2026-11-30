import numpy as np
import pandas as pd
import pytest
pytest.importorskip('torch')
from research.anomaly_triage import rank_score, select_threshold, evaluate_threshold
from research.stratified_development import stratified_day
from research.training_experiment import FEATURES


def test_empirical_rank_and_input_validation():
    assert np.allclose(rank_score([1,2,3],[0,2,4]),[0,2/3,1])
    with pytest.raises(ValueError):rank_score([2,1],[1])


def test_threshold_enforces_limit_per_capture():
    y=np.array([0,0,0,0,1]);groups=np.array(['a','a','b','b','b']);score=np.array([.8,.1,.2,.3,.7])
    threshold=select_threshold(y,score,groups,limit=0)
    result=evaluate_threshold(y,score,groups,threshold)
    assert all(1-v['benign_recall']<=1e-12 for v in result['per_capture'].values())
    assert result['attack_recall']==0


def test_stratified_sampling_keeps_rare_labels(tmp_path):
    rows=[]
    for label in ['Benign']*40+['Bot']*3:
        row=dict.fromkeys(FEATURES,1.0);row['Label']=label;rows.append(row)
    path=tmp_path/'data.csv';pd.DataFrame(rows).to_csv(path,index=False)
    sample,counts=stratified_day(path,seed=7,benign_cap=5,attack_cap=5)
    assert counts['population']=={'Benign':40,'Bot':3}
    assert counts['sample']=={'Benign':5,'Bot':3}
    assert sample.target.sum()==3


def test_budget_threshold_respects_ties_and_zero_budget():
    from research.review_budget import budget_threshold
    scores=np.array([.1,.2,.2,.9])
    t=budget_threshold(scores,.5)
    assert np.count_nonzero(scores>=t)<=2
    assert np.count_nonzero(scores>=t)==1
    assert np.count_nonzero(scores>=budget_threshold(scores,0))==0
    with pytest.raises(ValueError):budget_threshold(scores,1.5)
