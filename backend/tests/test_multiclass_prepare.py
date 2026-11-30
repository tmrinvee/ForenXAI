import gzip
from pathlib import Path
import pandas as pd
import pytest

from research.multiclass_prepare import sample_one


def test_benign_cwr_values_are_coalesced_without_relabeling(tmp_path):
    source = tmp_path / 'Benign.csv.gz'
    with gzip.open(source, 'wt') as out:
        out.write('Flow Duration,CWR Flag Cnt,CWE Flag Count,Label\n1,,1,benign\n2,0,,Benign\n')
    frame, stats = sample_one('Benign', [source], ['Flow Duration', 'CWR Flag Count'], 10, 42, 2)
    values = dict(zip(frame['Flow Duration'], frame['CWR Flag Count']))
    assert values == {1.0: 1.0, 2.0: 0.0}
    assert stats['coalesced_cwe_when_cwr_missing'] == 1
    assert set(frame.Label) == {'Benign'}


def test_unexpected_source_label_is_not_silently_rewritten(tmp_path):
    source = tmp_path / 'DoS.csv.gz'
    with gzip.open(source, 'wt') as out:
        out.write('Flow Duration,CWE Flag Count,Label\n1,0,unrelated\n')
    with pytest.raises(ValueError, match='unexpected source labels'):
        sample_one('DoS', [source], ['Flow Duration', 'CWR Flag Count'], 10, 42, 2)
