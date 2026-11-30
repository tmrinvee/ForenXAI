import pandas as pd
import pytest

from research.exploratory_five_class_data import map_labels, select_rows


def test_select_rows_use_one_based_csv_rows_excluding_header():
    flows = pd.DataFrame({'Protocol': [6, 6, 17], 'value': [11, 22, 33], 'Label': ['old'] * 3})
    selected = select_rows(flows, [4, 2], ['DoS', 'Benign'], 'example')
    assert selected['FlowCSVRow'].tolist() == [4, 2]
    assert selected['value'].tolist() == [33, 11]
    assert selected['Label'].tolist() == ['DoS', 'Benign']
    assert selected['CaptureID'].tolist() == ['example', 'example']


@pytest.mark.parametrize('rows', [[1], [5], [2, 2], [2.5]])
def test_select_rows_reject_invalid_numbers(rows):
    flows = pd.DataFrame({'value': [11, 22, 33]})
    with pytest.raises(ValueError):
        select_rows(flows, rows, ['DoS'] * len(rows), 'example')


def test_source_label_mapping_requires_exact_tuple():
    columns = ['label', 'type', 'subtype']
    frame = pd.DataFrame([['Malicious', 'Mirai', 'Mirai DDoS SYN']], columns=columns)
    assert map_labels(frame, columns) == ['DDoS']
    frame.loc[0, 'subtype'] = 'unknown'
    with pytest.raises(ValueError):
        map_labels(frame, columns)
