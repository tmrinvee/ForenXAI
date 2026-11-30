import numpy as np
import pandas as pd
import pytest

from research.predict_union_detector import predict
from research.xgb_anomaly_union import XGBAnomalyUnion, union_decision


def test_union_includes_either_branch_and_preserves_threshold_ties():
    result = union_decision([.9, .2, .5, .1], [.1, .9, .5, .1], .5, .5)
    np.testing.assert_array_equal(result, [True, True, True, False])


def test_union_rejects_invalid_inputs():
    with pytest.raises(ValueError): union_decision([.1], [.2, .3], .5, .5)
    with pytest.raises(ValueError): union_decision([float('nan')], [.2], .5, .5)
    with pytest.raises(ValueError): union_decision([.1], [.2], float('inf'), .5)


def test_research_output_keeps_branch_flags_separate():
    class Detector:
        n_features_in_ = 1
        def score_components(self, x):
            return np.array([.8, .1]), np.array([.1, .9])
    class Imputer:
        def transform(self, x): return x.to_numpy()
    artifact = {'models': [XGBAnomalyUnion(Detector(), .5, .5)], 'features': ['x'], 'imputer': Imputer()}
    output = predict(artifact, pd.DataFrame({'x': [1., 2.]}))
    assert output.supervised_flag.tolist() == [True, False]
    assert output.anomaly_flag.tolist() == [False, True]
    assert output.review_flag.tolist() == [True, True]
    with pytest.raises(ValueError): predict(artifact, pd.DataFrame({'wrong': [1.]}))
