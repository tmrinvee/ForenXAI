import csv
import json

import pytest

from research.audit_flow_features import FEATURES, audit


def write_fixture(path, rows):
    with path.open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=[*FEATURES, 'Label'])
        writer.writeheader()
        for values in rows:
            writer.writerow({**{name: '0' for name in FEATURES}, **values})


def test_counts_chunk_boundaries_and_ignores_labels(tmp_path):
    a, b = tmp_path / 'a.csv', tmp_path / 'b.csv'
    write_fixture(a, [{'Flow Duration': '1', 'Label': 'malicious'},
                      {'Flow Duration': 'nan', 'Flow Bytes/s': 'inf', 'Label': 'benign'},
                      {'Flow Duration': '3', 'Flow Bytes/s': 'bad'}])
    write_fixture(b, [{'Flow Duration': '', 'Flow Bytes/s': '-Infinity'}])
    result = audit([a, b], chunksize=1)
    assert result['rows'] == 4
    assert result['aggregate_features']['Flow Duration'] == {
        'missing': 2, 'nonfinite': 0, 'malformed': 0, 'finite': 2,
        'min': 1.0, 'max': 3.0, 'constant_among_finite': False}
    assert result['aggregate_features']['Flow Bytes/s']['nonfinite'] == 2
    assert result['aggregate_features']['Flow Bytes/s']['malformed'] == 1
    assert result['aggregate_features']['Total Fwd Packet']['constant_among_finite']
    assert 'malicious' not in json.dumps(result)
    assert 'Label' not in result['candidate_feature_order']


def test_invalid_schema_and_duplicate_inputs_refused(tmp_path):
    path = tmp_path / 'input.csv'
    path.write_text('Flow Duration,Label\n1,x\n')
    with pytest.raises(ValueError, match='missing expected'):
        audit([path])
    with pytest.raises(ValueError, match='duplicate input'):
        audit([path, path])
    path.write_text('Flow Duration,Flow Duration\n1,2\n')
    with pytest.raises(ValueError, match='duplicate column'):
        audit([path])
