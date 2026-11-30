"""Validate retained candidate evidence; these checks do not rerun Java."""
import csv
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'research' / 'extractor_validation'
COMBINED = FIXTURES / 'combined_candidate'
sys.path.insert(0, str(ROOT / 'backend' / 'research'))
from validate_known_flow_fixture import validate


def read_rows(name):
    with (COMBINED / f'{name}-flows.csv').open(newline='') as stream:
        return list(csv.DictReader(stream))


def test_combined_known_flow_fields():
    report = validate(FIXTURES / 'tcp_udp_known_flows.pcap', COMBINED / 'known-flows.csv')
    assert report['checks'] == 18 and report['failed_checks'] == 0


def test_combined_boundaries():
    expected = {'halfclose': [(4, 2, 2)], 'retransmit': [(4, 3, 3)]}
    for name, expected_counts in expected.items():
        actual = [(int(r['Total Fwd Packet']), int(r['Total Bwd packets']), int(r['FIN Flag Count'])) for r in read_rows(name)]
        assert actual == expected_counts
    timeout = read_rows('timeout')
    assert len(timeout) == 2
    assert all(int(r['Total Fwd Packet']) + int(r['Total Bwd packets']) == 1 for r in timeout)


def test_combined_run_records_expose_all_packet_totals():
    for name, packets, flows in [('known', 8, 2), ('halfclose', 6, 1), ('retransmit', 7, 1), ('timeout', 2, 2), ('dns', 53996, 22182)]:
        result = json.loads((COMBINED / f'{name}-run.json').read_text())
        assert result['success'] is True
        assert result['packet_audit']['ipv4_tcp_udp'] == packets
        assert result['outputs'][0]['flow_packet_count_sum'] == packets
        assert result['outputs'][0]['rows'] == flows
