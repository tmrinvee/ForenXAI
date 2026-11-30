from pathlib import Path
import zipfile

import pandas as pd
import pytest

from research.tii_feature_match_audit import audit


FIELDS = ['Flow ID', 'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol', 'Timestamp', 'Flow Duration', 'Label', 'Traffic Type', 'Traffic Subtype']


def row(flow_id='f1', src='192.0.2.1', duration='10', label='Malicious'):
    return [flow_id, src, '80', '198.51.100.2', '1000', '6', 'different local timezone', duration, label, 'Bruteforce', 'Bruteforce DNS']


def inputs(tmp_path, local_rows, author_rows):
    local_path = tmp_path / 'local.csv'
    published_path = tmp_path / 'author.zip'
    pd.DataFrame(local_rows, columns=FIELDS).drop(columns=['Label', 'Traffic Type', 'Traffic Subtype']).to_csv(local_path, index=False)
    author = pd.DataFrame(author_rows, columns=FIELDS).to_csv(index=False)
    with zipfile.ZipFile(published_path, 'w') as archive:
        archive.writestr('data.csv', author)
    return local_path, published_path


def test_unique_ambiguous_and_unmatched_candidates(tmp_path):
    local, author = inputs(tmp_path, [row(), row(flow_id='f2'), row(flow_id='f3')],
                           [row(), row(flow_id='f2'), row(flow_id='f2'), row(flow_id='f4')])
    result = audit(local, author, tmp_path / 'out', chunksize=2)
    assert (result['unique_both_sides_local_rows'], result['ambiguous_local_rows'], result['unmatched_local_rows']) == (1, 1, 1)
    assert result['published_rows_scanned'] == 4
    out = pd.read_csv(tmp_path / 'out' / 'candidate_pairs_for_review.csv')
    assert out['unique_both_sides'].tolist() == [True, False, False]
    with pytest.raises(FileExistsError):
        audit(local, author, tmp_path / 'out')


def test_timestamp_excluded_feature_difference_does_not_match(tmp_path):
    local, author = inputs(tmp_path, [row(duration='10')], [row(duration='10.0001')])
    result = audit(local, author, tmp_path / 'out')
    assert result['unmatched_local_rows'] == 1
    assert result['candidate_pairs'] == 0


def test_duplicate_local_rows_are_ambiguous_even_if_author_unique(tmp_path):
    local, author = inputs(tmp_path, [row(), row()], [row()])
    result = audit(local, author, tmp_path / 'out')
    assert result['unique_both_sides_local_rows'] == 0
    assert result['ambiguous_local_rows'] == 2


def test_explicit_nan_matches_but_empty_or_malformed_numeric_rejected(tmp_path):
    local, author = inputs(tmp_path, [row(duration='NaN')], [row(duration='NaN')])
    assert audit(local, author, tmp_path / 'out')['unique_both_sides_local_rows'] == 1
    invalid_dir = tmp_path / 'invalid'
    invalid_dir.mkdir()
    local, author = inputs(invalid_dir, [row(duration='not_a_number')], [row()])
    with pytest.raises(ValueError):
        audit(local, author, invalid_dir / 'out')
