import csv
from pathlib import Path
import sys
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'backend' / 'research'))
from audit_singleton_recovery import audit

CAPTURE = ROOT / 'research/extractor_validation/tcp_udp_known_flows.pcap'
ORIGINAL = ROOT / 'research/extractor_validation/tcp_udp_java_prototype.csv'


def write_csv(path, rows):
    with path.open('w', newline='') as f:
        csv.writer(f).writerows(rows)


def test_unchanged_candidate_preserves_all_rows_and_packet_count():
    result = audit(CAPTURE, ORIGINAL, ORIGINAL)
    assert result['input_packet_audit']['ipv4_tcp_udp'] == 8
    assert result['original_flow_packet_count'] == result['candidate_flow_packet_count'] == 8
    assert result['added_rows'] == result['removed_rows'] == 0


def test_reports_added_singleton_and_detects_altered_existing_row(tmp_path):
    with ORIGINAL.open(newline='') as f:
        rows = list(csv.reader(f))
    singleton = list(rows[1])
    singleton[rows[0].index('Total Fwd Packet')] = '1'
    singleton[rows[0].index('Total Bwd packets')] = '0'
    candidate = tmp_path / 'candidate.csv'
    write_csv(candidate, [*rows, singleton])
    result = audit(CAPTURE, ORIGINAL, candidate)
    assert result['added_rows'] == result['added_single_packet_rows'] == 1
    assert result['removed_rows'] == 0
    assert result['candidate_flow_packet_count'] == 9
    rows[1][rows[0].index('Flow Duration')] = '123'
    write_csv(candidate, rows)
    result = audit(CAPTURE, ORIGINAL, candidate)
    assert result['removed_rows'] == result['added_rows'] == 1


def test_rejects_non_integer_counts(tmp_path):
    with ORIGINAL.open(newline='') as f:
        rows = list(csv.reader(f))
    rows[1][rows[0].index('Total Fwd Packet')] = '1.0'
    candidate = tmp_path / 'candidate.csv'
    write_csv(candidate, rows)
    with pytest.raises(ValueError, match='invalid packet count'):
        audit(CAPTURE, ORIGINAL, candidate)
