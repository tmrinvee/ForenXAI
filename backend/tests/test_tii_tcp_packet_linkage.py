from decimal import Decimal
import csv
from pathlib import Path
import sys

import pytest
from scapy.all import Ether, IP, TCP, Raw, PcapWriter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research'))
from audit_tii_tcp_packet_linkage import audit, sha256


def fixture(tmp_path, *, duplicate=False, fragment=False, fragment_src='192.0.2.1', forward_bytes=3):
    capture = tmp_path / 'capture.pcap'
    a = Ether()/IP(src='192.0.2.1', dst='198.51.100.2')/TCP(sport=1234, dport=80, flags='PA')/Raw(b'abc')
    b = Ether()/IP(src='198.51.100.2', dst='192.0.2.1')/TCP(sport=80, dport=1234, flags='A')/Raw(b'de')
    a.time = Decimal('1000.100000')
    b.time = Decimal('1000.400000')
    writer = PcapWriter(str(capture), sync=True)
    writer.write(a)
    writer.write(b)
    if fragment:
        c = Ether()/IP(src=fragment_src, dst='198.51.100.2', proto=6, flags='MF')/Raw(b'x' * 24)
        c.time = Decimal('1000.5')
        writer.write(c)
    writer.close()
    flows = tmp_path / 'flows.csv'
    row = {'Src IP': '192.0.2.1', 'Src Port': '1234', 'Dst IP': '198.51.100.2',
           'Dst Port': '80', 'Protocol': '6', 'Timestamp': '01/01/1970 12:16:40 AM',
           'Flow Duration': '300000', 'Total Fwd Packet': '1', 'Total Bwd packets': '1',
           'Total Length of Fwd Packet': str(forward_bytes), 'Total Length of Bwd Packet': '2',
           'Fwd Header Length': '20', 'Bwd Header Length': '20'}
    with flows.open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=row.keys()); w.writeheader(); w.writerow(row)
        if duplicate: w.writerow(row)
    ledger = tmp_path / 'ledger.csv'
    source = {'capture_id': 'example', 'capture_sha256': sha256(capture), 'flow_csv_sha256': sha256(flows),
              'flow_csv_row': 2, 'published_csv_row': 10, 'source_label': 'Malicious',
              'source_traffic_type': 'Example', 'source_traffic_subtype': 'Example subtype'}
    with ledger.open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=source.keys()); w.writeheader(); w.writerow(source)
    return capture, flows, ledger


def test_packet_linkage_reports_agreement_without_verifying_attack_label(tmp_path):
    capture, flows, ledger = fixture(tmp_path)
    matches = []
    result = audit(capture, flows, ledger, 'example', 0, matches)
    assert result['counts']['packet_fields_agree'] == 1
    assert matches[0]['review_status'] == 'PACKET_FIELDS_AGREE_LABEL_UNVERIFIED'
    assert matches[0]['split'] == ''


def test_detects_wrong_payload_and_clock(tmp_path):
    capture, flows, ledger = fixture(tmp_path, forward_bytes=4)
    result = audit(capture, flows, ledger, 'example', 60)
    assert result['counts']['rows_with_mismatch'] == 1
    assert result['field_mismatches']['Total Length of Fwd Packet'] == 1
    assert result['field_mismatches']['Timestamp seconds'] == 1


def test_reused_tuple_is_excluded(tmp_path):
    capture, flows, ledger = fixture(tmp_path, duplicate=True)
    result = audit(capture, flows, ledger, 'example', 0)
    assert result['counts']['output_tuple_reused_rows'] == 2
    assert result['counts'].get('packet_fields_agree', 0) == 0


def test_fragments_prevent_unsafe_confirmation(tmp_path):
    capture, flows, ledger = fixture(tmp_path, fragment=True)
    result = audit(capture, flows, ledger, 'example', 0)
    assert result['counts']['fragmented_tcp_packets'] == 1
    assert result['counts']['ip_pair_has_fragmented_tcp_packets'] == 1
    assert result['counts'].get('packet_fields_agree', 0) == 0


def test_rejects_changed_capture_or_missing_ledger(tmp_path):
    capture, flows, ledger = fixture(tmp_path)
    capture.write_bytes(capture.read_bytes() + b'x')
    with pytest.raises(ValueError, match='provenance'):
        audit(capture, flows, ledger, 'example', 0)
    with pytest.raises(ValueError, match='No candidate'):
        audit(capture, flows, ledger, 'unknown', 0)


def test_fragment_on_another_ip_pair_does_not_exclude_tuple(tmp_path):
    capture, flows, ledger = fixture(tmp_path, fragment=True, fragment_src='192.0.2.99')
    result = audit(capture, flows, ledger, 'example', 0)
    assert result['counts']['fragmented_tcp_packets'] == 1
    assert result['counts']['packet_fields_agree'] == 1
