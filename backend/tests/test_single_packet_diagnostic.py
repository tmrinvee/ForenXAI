"""Regression tests for the retained, research-only single-packet observations.

These tests inspect recorded outputs; they do not build or validate an extractor.
"""
import csv
import hashlib
import importlib.util
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = ROOT / 'research' / 'extractor_validation'


def rows(name):
    with (ARTIFACTS / name).open(newline='') as stream:
        return list(csv.DictReader(stream, skipinitialspace=True))


def test_timeout_fixture_and_observed_rows():
    raw = (ARTIFACTS / 'single_packet_timeout.pcap').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == '48dac973c22f5ea24d36ea1ba24757e665f6b4cecac292be060cebbb228d9b9e'
    assert rows('single_packet_timeout_original.csv') == []
    diagnostic = rows('single_packet_timeout_diagnostic.csv')
    assert len(diagnostic) == 2
    for row in diagnostic:
        assert (row['Src IP'], row['Src Port'], row['Dst IP'], row['Dst Port'], row['Protocol']) == (
            '192.0.2.40', '50040', '198.51.100.40', '53', '17')
        assert row['Flow Duration'] == '0'
        assert row['Total Fwd Packet'] == '1'
        assert row['Total Bwd packets'] == '0'
        assert row['Total Length of Fwd Packet'] == '1.0'
        assert not math.isfinite(float(row['Flow Bytes/s']))
        assert not math.isfinite(float(row['Flow Packets/s']))


def test_single_packets_emitted_but_nonfinite_and_fragment_still_invalid():
    observed = rows('single_packet_diagnostic_edge.csv')
    assert len(observed) == 4
    by_ip = {(r['Src IP'], r['Src Port'], r['Protocol']): r for r in observed}
    for key in [('192.0.2.10', '50001', '17'), ('192.0.2.11', '50002', '6')]:
        row = by_ip[key]
        assert row['Total Fwd Packet'] == '1'
        assert row['Total Bwd packets'] == '0'
        for name in ['Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min']:
            assert not math.isfinite(float(row[name]))
    # The prototype still turns subsequent IPv4 fragments into a protocol-zero row.
    assert ('192.0.2.12', '0', '0') in by_ip
    assert ('192.0.2.12', '50004', '17') in by_ip


def test_diagnostic_output_keeps_18_known_flow_checks():
    spec = importlib.util.spec_from_file_location('fixture_validator', ROOT / 'backend' / 'research' / 'validate_known_flow_fixture.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.validate(ARTIFACTS / 'tcp_udp_known_flows.pcap', ARTIFACTS / 'single_packet_diagnostic_known.csv')
    assert result['checks'] == 18
    assert result['failed_checks'] == 0
    assert (ARTIFACTS / 'single_packet_diagnostic_known.csv').read_bytes() == (ARTIFACTS / 'tcp_udp_java_prototype.csv').read_bytes()
