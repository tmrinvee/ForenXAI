"""Tests of overlap counting; sample data never used as study evidence."""
import importlib.util
from pathlib import Path

import pytest

pytest.importorskip('pyarrow')
pd = pytest.importorskip('pandas')

SCRIPT = Path(__file__).resolve().parents[1] / 'research' / 'audit_uwf_multitactic.py'
spec = importlib.util.spec_from_file_location('audit_uwf_multitactic', SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_counts_overlaps_by_uid_and_ignores_missing_identity(tmp_path):
    rows = [
        ('one', 'Exfiltration', 'T1048', 'True'),
        ('one', 'Initial Access', 'T1190', 'True'),
        ('one', 'Initial Access', 'T1190', 'True'),
        ('two', 'Reconnaissance', 'T1595', 'True'),
        (None, 'Exfiltration', 'T1048', 'True'),
        (None, 'Defense Evasion', 'T1000', 'True'),
    ]
    frame = pd.DataFrame(rows, columns=['uid', 'label_tactic', 'label_technique', 'label_binary'])
    frame['community_id'] = 'ignored'
    path = tmp_path / 'publisher.parquet'
    frame.to_parquet(path)
    result = module.audit(path)
    assert result['source_rows'] == 6
    assert result['exfiltration_rows'] == 2
    assert result['exfiltration_rows_with_missing_uid'] == 1
    assert result['exfiltration_distinct_nonmissing_uid'] == 1
    assert result['other_tactic_rows_sharing_exfil_uid'] == {'Initial Access': 2}
    assert result['exfil_uid_counts_also_seen_with_other_tactics'] == {'Initial Access': 1}
