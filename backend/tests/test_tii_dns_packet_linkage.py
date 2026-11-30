import csv
from decimal import Decimal

import pytest
from scapy.all import Ether, IP, UDP, Raw, PcapWriter

from research.audit_tii_dns_packet_linkage import audit, sha256


def write_csv(path, rows):
    with path.open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)


def fixture(tmp_path, *, wrong_payload=False, duplicate=False, fragment=False):
    pcap, flows, ledger = (tmp_path / name for name in ('input.pcap', 'flows.csv', 'ledger.csv'))
    packets = [
        Ether()/IP(src='192.0.2.1', dst='192.0.2.2')/UDP(sport=1234, dport=53)/Raw(b'abcd'),
        Ether()/IP(src='192.0.2.2', dst='192.0.2.1')/UDP(sport=53, dport=1234)/Raw(b'abc'),
    ]
    if fragment:
        packets.append(Ether()/IP(src='192.0.2.1', dst='192.0.2.2', flags='MF')/UDP(sport=9, dport=9)/Raw(b'abcd'))
    with PcapWriter(str(pcap), sync=True) as writer:
        for i, packet in enumerate(packets):
            packet.time = Decimal('1000.100000') + Decimal('0.200000') * i
            writer.write(packet)
    row = {'Src IP': '192.0.2.1', 'Src Port': '1234', 'Dst IP': '192.0.2.2', 'Dst Port': '53', 'Protocol': '17',
           'Timestamp': '01/01/1970 12:16:40 AM', 'Total Fwd Packet': '1', 'Total Bwd packets': '1',
           'Total Length of Fwd Packet': '5' if wrong_payload else '4', 'Total Length of Bwd Packet': '3',
           'Fwd Header Length': '8', 'Bwd Header Length': '8', 'Flow Duration': '200000'}
    write_csv(flows, [row, row] if duplicate else [row])
    ledger_row = {'capture_id': 'bruteforce_dns', 'capture_sha256': sha256(pcap), 'flow_csv_sha256': sha256(flows),
                  'flow_csv_row': '2', 'published_csv_row': '37', 'source_label': 'Malicious', 'source_traffic_type': 'Bruteforce',
                  'source_traffic_subtype': 'Bruteforce DNS'}
    write_csv(ledger, [ledger_row])
    return pcap, flows, ledger


def test_packet_linkage_checks_every_selected_measure(tmp_path):
    pcap, flows, ledger = fixture(tmp_path)
    matches = []
    result = audit(pcap, flows, ledger, 0, matches)
    assert result['counts']['packet_fields_agree'] == 1
    assert matches[0]['published_csv_row'] == '37'
    assert matches[0]['review_status'] == 'PACKET_FIELDS_AGREE_LABEL_UNVERIFIED'
    assert not matches[0]['session_id'] and not matches[0]['split']
    assert result['publisher_source_labels_for_agreeing_rows'][0]['rows'] == 1
    result = audit(pcap, flows, ledger, 60)
    assert result['field_mismatches'] == {'Timestamp seconds': 1}


def test_disagreement_and_duplicate_tuples_are_not_accepted(tmp_path):
    first = tmp_path / 'first'
    first.mkdir()
    result = audit(*fixture(first, wrong_payload=True), 0)
    assert result['field_mismatches'] == {'Total Length of Fwd Packet': 1}
    assert result['counts'].get('packet_fields_agree', 0) == 0
    second = tmp_path / 'second'
    second.mkdir()
    result = audit(*fixture(second, duplicate=True), 0)
    assert result['counts']['output_tuple_reused_rows'] == 2
    assert result['counts'].get('packet_fields_agree', 0) == 0


def test_unassignable_fragments_and_changed_provenance_are_rejected(tmp_path):
    pcap, flows, ledger = fixture(tmp_path, fragment=True)
    result = audit(pcap, flows, ledger, 0)
    assert result['counts']['capture_has_unassignable_packets'] == 1
    assert result['counts'].get('packet_fields_agree', 0) == 0
    flows.write_text(flows.read_text() + '\n')
    with pytest.raises(ValueError, match='provenance'):
        audit(pcap, flows, ledger, 0)
