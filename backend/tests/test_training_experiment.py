import numpy as np
import pandas as pd
import pytest
pytest.importorskip('torch')
pytest.importorskip('xgboost')
from research.training_experiment import (FEATURES, SPLITS, weights_from_losses, make_model, metrics, sample_day)


def test_capture_splits_do_not_overlap():
    all_captures = sum(SPLITS.values(), [])
    assert len(all_captures) == len(set(all_captures))


def test_combined_weights_prioritize_hard_groups_and_balance_classes():
    y=np.array([0, 0, 1, 1]); groups=np.array(['a','b','a','b'])
    # b is harder in each class.
    w=weights_from_losses(y,groups,[.1,.8,.9,.2],'capture_class')
    assert w[1]>w[0] and w[3]>w[2]
    assert np.isclose(w[y==0].sum(),w[y==1].sum())
    assert np.isclose(w.mean(),1)


def test_metrics_report_per_capture_and_false_positives():
    m=metrics([0,0,1,1],[.1,.9,.8,.2],['a','a','b','b'],.1)
    assert m['confusion_matrix']==[[1,1],[1,1]]
    assert m['false_positive_rate']==.5
    assert m['per_capture']['a']['attack_recall'] is None


def test_weighted_model_refit_changes_predictions():
    # More weight on the minority label changes an actual estimator fit.
    x=np.zeros((20,len(FEATURES))); y=np.array([0]*16+[1]*4)
    a=make_model('random_forest').fit(x,y)
    b=make_model('random_forest').fit(x,y,model__sample_weight=np.where(y==1,10.,1.))
    assert b.predict_proba(x)[0,1] > a.predict_proba(x)[0,1]


def test_sampling_skips_embedded_header_and_rejects_unknown_labels(tmp_path):
    f=tmp_path/'input.csv'
    rows=[dict.fromkeys(FEATURES,1),dict.fromkeys(FEATURES,2)]
    rows[0]['Label']='Benign';rows[1]['Label']='Bot'
    pd.DataFrame(rows).to_csv(f,index=False)
    with f.open('a') as out: out.write(','.join(FEATURES+['Label'])+'\n')
    frame,info=sample_day(f,2,42)
    assert set(frame.target)=={0,1} and info['rows_seen']==2
    rows[1]['Label']='unrecognized';pd.DataFrame(rows).to_csv(f,index=False)
    with pytest.raises(ValueError, match='unknown or missing labels'): sample_day(f,2,42)
