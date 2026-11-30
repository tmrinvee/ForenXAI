"""Regression tests for independent mathematical fixture comparisons."""
import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from research import validate_feature_diagnostic as diagnostic

ROOT = Path(__file__).resolve().parents[2]
FEATURE = ROOT / 'research/extractor_validation/feature_candidate'
OLD = ROOT / 'research/extractor_validation/combined_candidate/known-flows.csv'


def test_original_candidate_exposes_multiple_feature_disagreements():
    result = diagnostic.inspect(OLD, FEATURE / 'asymmetric-original.csv')
    assert result['checks'] == 19
    assert result['passed'] == 2
    failures = {row['feature'] for row in result['results'] if not row['passed']}
    assert {'Packet Length Mean', 'Packet Length Std', 'Packet Length Variance',
            'Average Packet Size', 'Fwd Act Data Pkts', 'Down/Up Ratio',
            'Bwd PSH Flags'} == failures


def test_diagnostic_patch_fixes_selected_values_but_not_reverse_psh():
    result = diagnostic.inspect(FEATURE / 'known-corrected.csv', FEATURE / 'asymmetric-corrected.csv')
    failed = [row for row in result['results'] if not row['passed']]
    assert result['passed'] == 18
    assert len(failed) == 1
    assert failed[0]['feature'] == 'Bwd PSH Flags'
    assert failed[0]['expected'] == 1 and failed[0]['actual'] == 0


def test_checker_rejects_unexpected_flow(tmp_path):
    source = (FEATURE / 'asymmetric-corrected.csv').read_text()
    altered = tmp_path / 'altered.csv'
    altered.write_text(source.replace('192.0.2.20', '192.0.2.21'))
    with pytest.raises(ValueError, match='unexpected'):
        diagnostic.inspect(FEATURE / 'known-corrected.csv', altered)


def test_checker_rejects_changed_fixture(tmp_path, monkeypatch):
    bad = tmp_path / 'fake.pcap'
    bad.write_bytes(b'not a real fixture')
    monkeypatch.setitem(diagnostic.FILES, 'known_pcap', (bad, '0' * 64))
    with pytest.raises(ValueError, match='hash mismatch'):
        diagnostic.inspect(FEATURE / 'known-corrected.csv', FEATURE / 'asymmetric-corrected.csv')


def test_second_diagnostic_patch_matches_all_selected_feature_expectations():
    result = diagnostic.inspect(FEATURE / 'known-v2.csv', FEATURE / 'asymmetric-v2.csv')
    assert result['checks'] == 19
    assert result['failed'] == 0


def test_second_diagnostic_retains_fin_and_singleton_fixture_counts():
    import csv
    for name, expected_rows, expected_packets in (
        ('tcp_half_close', 1, 6), ('tcp_fin_retransmit', 1, 7), ('single_packet_timeout', 2, 2)
    ):
        with (FEATURE / (name + '-v2.csv')).open(newline='') as f:
            rows = list(csv.DictReader(f))
        assert len(rows) == expected_rows
        assert sum(int(row['Total Fwd Packet']) + int(row['Total Bwd packets']) for row in rows) == expected_packets
