import csv
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'backend' / 'research'))
from validate_known_flow_fixture import validate

CAPTURE = ROOT / 'research/extractor_validation/tcp_udp_known_flows.pcap'
FLOWS = ROOT / 'research/extractor_validation/tcp_udp_java_prototype.csv'


def altered_csv(tmp_path, change):
    with FLOWS.open(newline='') as source:
        rows = list(csv.reader(source))
    change(rows)
    dest = tmp_path / 'flows.csv'
    with dest.open('w', newline='') as output:
        csv.writer(output).writerows(rows)
    return dest


def test_selected_independently_specified_features():
    report = validate(CAPTURE, FLOWS)
    assert report['actual_flow_count'] == 2
    assert report['checks'] == 18
    assert report['failed_checks'] == 0


def test_detects_wrong_packet_count(tmp_path):
    def change(rows):
        rows[1][rows[0].index('Total Fwd Packet')] = '99'
    report = validate(CAPTURE, altered_csv(tmp_path, change))
    assert report['failed_checks'] == 1


def test_rejects_duplicate_flow(tmp_path):
    with pytest.raises(ValueError, match='Unexpected or repeated'):
        validate(CAPTURE, altered_csv(tmp_path, lambda rows: rows.append(rows[1])))


def test_rejects_different_capture(tmp_path):
    capture = tmp_path / 'modified.pcap'
    capture.write_bytes(CAPTURE.read_bytes() + b'\x00')
    with pytest.raises(ValueError, match='capture hash differs'):
        validate(capture, FLOWS)
