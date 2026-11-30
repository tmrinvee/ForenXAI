import hashlib
import json

import pandas as pd
import pytest
from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw, wrpcap, wrpcapng

from app.services.mac_flowmeter import generate_mac_flow_csv


@pytest.mark.parametrize('writer,extension', [(wrpcap, 'pcap'), (wrpcapng, 'pcapng')])
def test_capture_extracts_bidirectional_flows_and_counts_skipped_packets(tmp_path, monkeypatch, writer, extension):
    monkeypatch.setenv('FORENXAI_DATA_DIR', str(tmp_path))
    (tmp_path / 'cases' / 'test').mkdir(parents=True)
    path = tmp_path / f'input.{extension}'
    packets = [
        Ether()/IP(src='192.0.2.1',dst='192.0.2.2')/TCP(sport=1234,dport=80,flags='S'),
        Ether()/IP(src='192.0.2.2',dst='192.0.2.1')/TCP(sport=80,dport=1234,flags='SA'),
        Ether()/IP(src='192.0.2.1',dst='192.0.2.2')/TCP(sport=1234,dport=80,flags='A')/Raw(b'hello'),
        Ether()/IP(src='192.0.2.1',dst='192.0.2.2')/ICMP(),
        Ether()/IP(src='192.0.2.1',dst='192.0.2.2',flags='MF')/UDP(sport=11,dport=12)/Raw(b'fragment'),
    ]
    writer(str(path), packets)
    before = hashlib.sha256(path.read_bytes()).digest()
    output = generate_mac_flow_csv(path, 'test')
    assert hashlib.sha256(path.read_bytes()).digest() == before
    frame = pd.read_csv(output)
    assert len(frame) == 1
    row = frame.iloc[0]
    assert row['Src IP'] == '192.0.2.1' and row['Dst IP'] == '192.0.2.2'
    assert row['Total Fwd Packet'] == 2 and row['Total Bwd packets'] == 1
    metadata = json.loads(output.with_suffix('.metadata.json').read_text())
    assert metadata['counts'] == {'total_packets': 5, 'processed_packets': 3, 'skipped_non_tcp_udp': 1, 'skipped_fragments': 1}
    assert metadata['feature_semantics_verified'] is False
    again = generate_mac_flow_csv(path, 'test')
    assert again != output and output.exists() and again.exists()


def test_exploratory_schema_includes_computed_forward_features(tmp_path, monkeypatch):
    """Check requested values, not equivalence with the training extractor."""
    import csv
    from app.services import model_service

    monkeypatch.setenv('FORENXAI_DATA_DIR', str(tmp_path))
    monkeypatch.delenv('FORENXAI_MODEL_VARIANT', raising=False)
    monkeypatch.setattr(model_service, 'get_expected_features', lambda: [
        'Flow Duration', 'Fwd Act Data Pkts', 'Fwd Seg Size Min'])
    (tmp_path / 'cases' / 'test').mkdir(parents=True)
    capture = tmp_path / 'forward.pcap'
    wrpcap(str(capture), [
        Ether()/IP(src='192.0.2.1', dst='192.0.2.2')/TCP(sport=1234, dport=80, flags='S'),
        Ether()/IP(src='192.0.2.1', dst='192.0.2.2')/TCP(sport=1234, dport=80, flags='A')/Raw(b'hello'),
    ])
    output = generate_mac_flow_csv(capture, 'test')
    with output.open(newline='') as stream:
        reader = csv.DictReader(stream)
        row = next(reader)
        assert len(reader.fieldnames) == len(set(reader.fieldnames))
    assert int(row['Fwd Act Data Pkts']) == 1
    assert int(row['Fwd Seg Size Min']) == 40
    meta = json.loads(output.with_suffix('.metadata.json').read_text())
    assert meta['model_variant'] == 'exploratory-five'
    assert meta['feature_semantics_verified'] is False


def test_synack_first_is_backward_and_non_tcp_capture_fails(tmp_path, monkeypatch):
    monkeypatch.setenv('FORENXAI_DATA_DIR', str(tmp_path))
    (tmp_path / 'cases' / 'test').mkdir(parents=True)
    path = tmp_path / 'input.pcap'
    wrpcap(str(path), [Ether()/IP(src='192.0.2.2',dst='192.0.2.1')/TCP(sport=80,dport=1234,flags='SA')])
    row = pd.read_csv(generate_mac_flow_csv(path, 'test')).iloc[0]
    assert row['Src IP'] == '192.0.2.1' and row['Dst IP'] == '192.0.2.2'
    assert row['Total Fwd Packet'] == 0 and row['Total Bwd packets'] == 1
    wrpcap(str(path), [Ether()/IP()/ICMP()])
    with pytest.raises(ValueError, match='No supported TCP/UDP flows'):
        generate_mac_flow_csv(path, 'test')


def test_python_extractor_synthetic_udp_characterization_is_repeatable(tmp_path, monkeypatch):
    """Characterize this Python extractor only; it is not Java or OS parity validation."""
    import statistics
    from decimal import Decimal

    monkeypatch.setenv('FORENXAI_DATA_DIR', str(tmp_path))
    (tmp_path / 'cases' / 'test').mkdir(parents=True)
    capture = tmp_path / 'characterize.pcap'
    packets = []
    for index, length in enumerate((2, 4, 6)):
        packet = Ether()/IP(src='192.0.2.1', dst='192.0.2.2')/UDP(sport=1234, dport=53)/Raw(b'x' * length)
        packet.time = Decimal('1700000000') + Decimal(index) / 10
        packets.append(packet)
    wrpcap(str(capture), packets)
    first = pd.read_csv(generate_mac_flow_csv(capture, 'test'))
    second = pd.read_csv(generate_mac_flow_csv(capture, 'test'))
    pd.testing.assert_frame_equal(first, second)
    assert len(first) == 1
    assert first.iloc[0]['Timestamp'] == '2023-11-14T22:13:20+00:00'
    assert first.iloc[0]['Flow Duration'] == 200_000
    assert first.iloc[0]['Total Fwd Packet'] == 3
    assert first.iloc[0]['Fwd Packet Length Std'] == pytest.approx(statistics.pstdev((2, 4, 6)))
    assert first.iloc[0]['Fwd Packet Length Std'] != pytest.approx(statistics.stdev((2, 4, 6)))


def test_nanosecond_capture_timestamps_truncated_to_integer_microseconds(tmp_path, monkeypatch):
    from decimal import Decimal
    from scapy.utils import PcapWriter

    monkeypatch.setenv('FORENXAI_DATA_DIR', str(tmp_path))
    (tmp_path / 'cases' / 'test').mkdir(parents=True)
    capture = tmp_path / 'nanosecond.pcap'
    packets = []
    for timestamp in ('1700000000.123456789', '1700000000.323457999'):
        packet = Ether()/IP(src='192.0.2.1', dst='192.0.2.2')/UDP(sport=1234, dport=53)/Raw(b'x')
        packet.time = Decimal(timestamp)
        packets.append(packet)
    with PcapWriter(str(capture), nano=True) as writer:
        for packet in packets:
            writer.write(packet)
    row = pd.read_csv(generate_mac_flow_csv(capture, 'test')).iloc[0]
    assert row['Timestamp'] == '2023-11-14T22:13:20.123456+00:00'
    assert row['Flow Duration'] == 200_001
