import numpy as np
import pytest
pytest.importorskip('torch')
from research.case_review_budget import select_top_budget


def test_exact_cap_and_deterministic_tie_break():
    scores=np.array([.9,.9,.8,.7,.6])
    assert select_top_budget(scores,.2).tolist()==[True,False,False,False,False]
    assert select_top_budget(scores,0).sum()==0
    assert select_top_budget(scores,1).sum()==5


def test_invalid_budget_and_scores():
    with pytest.raises(ValueError):select_top_budget([.1],1.1)
    with pytest.raises(ValueError):select_top_budget([float('nan')],.5)
    with pytest.raises(ValueError):select_top_budget([[.1]],.5)


def test_prioritize_applies_capacity_before_high_priority(monkeypatch):
    import pandas as pd
    import research.case_review_budget as module
    monkeypatch.setattr(module,'score_artifact',lambda artifact,frame: np.array([.9,.8,.7,.6]))
    result=module.prioritize({'threshold':.5},pd.DataFrame({'x':[1,2,3,4]}),.5)
    assert result.priority.tolist()==['high_priority','high_priority','not_selected_for_review','not_selected_for_review']
