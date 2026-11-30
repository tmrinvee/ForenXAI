"""Checks the opt-in diagnostic against hand-calculated packet lengths."""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'research'))
from diagnose_directional_std import candidate


def test_sample_conversion_matches_direct_calculation_and_preserves_input():
    forward = [0, 0, 46]
    backward = [0, 40]
    frame = pd.DataFrame({'Total Fwd Packet': [3],
                          'Fwd Packet Length Std': [np.std(forward)],
                          'Total Bwd packets': [2],
                          'Bwd Packet Length Std': [np.std(backward)],
                          'other_feature': [7]})
    original = frame.copy(deep=True)
    result = candidate(frame)
    assert result.loc[0, 'Fwd Packet Length Std'] == pytest.approx(np.std(forward, ddof=1))
    assert result.loc[0, 'Bwd Packet Length Std'] == pytest.approx(np.std(backward, ddof=1))
    assert result.loc[0, 'other_feature'] == 7
    pd.testing.assert_frame_equal(frame, original)


@pytest.mark.parametrize('count,std', [(1, 1), (-1, 0), (2.5, 0), (2, float('nan'))])
def test_rejects_inconsistent_inputs(count, std):
    frame = pd.DataFrame({'Total Fwd Packet': [count], 'Fwd Packet Length Std': [std],
                          'Total Bwd packets': [0], 'Bwd Packet Length Std': [0]})
    with pytest.raises(ValueError):
        candidate(frame)


def test_single_packet_and_empty_direction_remain_zero():
    frame = pd.DataFrame({'Total Fwd Packet': [1], 'Fwd Packet Length Std': [0],
                          'Total Bwd packets': [0], 'Bwd Packet Length Std': [0]})
    result = candidate(frame)
    assert result['Fwd Packet Length Std'][0] == result['Bwd Packet Length Std'][0] == 0
