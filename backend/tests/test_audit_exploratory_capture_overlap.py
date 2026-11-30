import csv

import pytest

from research.audit_exploratory_capture_overlap import audit


def write_rows(path, rows):
    with path.open('w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['CaptureID', 'FlowCSVRow', 'Label', 'split'])
        writer.writerows(rows)


def test_overlap_uses_capture_identity_not_class_and_counts_rows(tmp_path):
    path = tmp_path / 'assignments.csv'
    write_rows(path, [('cap-a', '2', 'DoS', 'train'), ('cap-a', '3', 'DoS', 'validation'),
                      ('cap-a', '4', 'DoS', 'test'), ('cap-b', '5', 'DoS', 'test')])
    result = audit(path)
    assert result['captures_shared_by_all_three_splits'] == ['cap-a']
    assert result['test_rows_from_a_training_capture'] == 1
    assert result['capture_ids_per_class']['DoS'] == ['cap-a', 'cap-b']


def test_rejects_same_flow_identity_in_two_splits(tmp_path):
    path = tmp_path / 'assignments.csv'
    write_rows(path, [('cap-a', '2', 'DoS', 'train'), ('cap-a', '2', 'DoS', 'test')])
    with pytest.raises(ValueError, match='identity'):
        audit(path)
