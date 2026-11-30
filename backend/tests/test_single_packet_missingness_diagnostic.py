"""Tests of synthetic data handling, not model performance or PCAP coverage."""
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from research.single_packet_missingness_diagnostic import FIELDS, diagnose

ROOT = Path(__file__).resolve().parents[2] / 'research' / 'extractor_validation'
TRAIN = ROOT / 'tcp_udp_java_prototype.csv'
HELDOUT = ROOT / 'single_packet_timeout_diagnostic.csv'


def test_single_packet_undefined_values_are_imputed_from_training_only():
    report = diagnose(TRAIN, HELDOUT)
    assert (report['training_rows'], report['heldout_rows']) == (2, 2)
    assert report['training_missing_count'] == dict.fromkeys(FIELDS, 0)
    assert report['heldout_missing_count'] == dict.fromkeys(FIELDS, 2)
    assert report['training_medians']['Flow Bytes/s'] == pytest.approx((30 + 100 / 3) / 2)
    assert report['training_medians']['Flow IAT Mean'] == 100000
    for row in report['heldout_rows_detail']:
        assert row['one_packet'] and row['duration_zero']
        assert row['missing_fields'] == list(FIELDS)
        # The median happens to equal the mean for this two-row fixture.
        np.testing.assert_allclose(list(row['scaled_fields'].values()), 0.0, atol=1e-6)


def test_heldout_extreme_does_not_change_training_medians(tmp_path):
    frame = pd.read_csv(HELDOUT, skipinitialspace=True)
    frame.loc[0, 'Flow Bytes/s'] = 1e18
    path = tmp_path / 'held.csv'
    frame.to_csv(path, index=False)
    assert diagnose(TRAIN, path)['training_medians'] == diagnose(TRAIN, HELDOUT)['training_medians']


def test_cannot_impute_when_training_field_has_no_finite_values(tmp_path):
    frame = pd.read_csv(TRAIN, skipinitialspace=True)
    frame['Flow Bytes/s'] = np.nan
    path = tmp_path / 'train.csv'
    frame.to_csv(path, index=False)
    with pytest.raises(ValueError, match='no finite observations'):
        diagnose(path, HELDOUT)


def test_bad_packet_context_or_same_file_fails(tmp_path):
    frame = pd.read_csv(HELDOUT, skipinitialspace=True)
    frame.loc[0, 'Total Fwd Packet'] = -1
    path = tmp_path / 'held.csv'
    frame.to_csv(path, index=False)
    with pytest.raises(ValueError, match='invalid duration or packet count'):
        diagnose(TRAIN, path)
    with pytest.raises(ValueError, match='fixture bytes must differ'):
        diagnose(TRAIN, TRAIN)
