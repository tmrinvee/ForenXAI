import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research'))
from compare_extractor_outputs import compare


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content)
    return path


def test_compare_finite_rows_ignores_order_but_detects_feature_and_flow_differences(tmp_path):
    a = write(tmp_path, 'a.csv', 'id,value\na,1\nb,2\n')
    b = write(tmp_path, 'b.csv', 'id,value\nb,2\na,1\n')
    result = compare(a, b, ['id'], ['value'])
    assert result['equal_on_fixture'] and result['matched_rows'] == 2
    b.write_text('id,value\na,1.2\nc,2\n')
    result = compare(a, b, ['id'], ['value'])
    assert not result['equal_on_fixture']
    assert result['left_only_rows'] == result['right_only_rows'] == 1
    assert result['feature_results'][0]['unequal'] == 1


def test_ambiguous_or_nonfinite_inputs_cannot_pass(tmp_path):
    a = write(tmp_path, 'a.csv', 'id,value,value\na,1,1\n')
    b = write(tmp_path, 'b.csv', 'id,value\na,nan\n')
    result = compare(a, b, ['id'], ['value'])
    assert not result['equal_on_fixture'] and result['feature_results'][0]['invalid'] == 1
    a.write_text('id,value,value\na,1,2\n')
    with pytest.raises(ValueError, match='conflicting duplicate'):
        compare(a, b, ['id'], ['value'])
    a.write_text('id,value\na,1\na,2\n')
    with pytest.raises(ValueError, match='duplicate identity'):
        compare(a, b, ['id'], ['value'])
    with pytest.raises(ValueError, match='nonnegative'):
        compare(a, b, ['id'], ['value'], abs_tol=-1)


def test_empty_or_missing_columns_cannot_pass(tmp_path):
    a = write(tmp_path, 'a.csv', 'id,value\n')
    assert not compare(a, a, ['id'], ['value'])['equal_on_fixture']
    with pytest.raises(ValueError, match='missing columns'):
        compare(a, a, ['id'], ['missing'])
