import csv
import json

import pytest
from scapy.all import Ether, IP, UDP, Raw, RawPcapReader, fragment, wrpcap
from research.derive_ipv4_tcp_udp_capture import derive, outer_ethertype


def test_derivative_preserves_packet_bytes_order_and_indices(tmp_path):
    source = tmp_path / 'input.pcap'
    mac = dict(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')
    a = Ether(**mac)/IP(src='192.0.2.1',dst='198.51.100.1')/UDP(sport=1000,dport=53)/Raw(b'one')
    unknown = Ether(type=0x88a2, **mac)/Raw(b'other layer')
    b = Ether(**mac)/IP(src='192.0.2.2',dst='198.51.100.2')/UDP(sport=2000,dport=53)/Raw(b'two')
    wrpcap(str(source), [a, unknown, b])
    original = source.read_bytes()
    out = tmp_path / 'result'
    result = derive(source, out)
    assert source.read_bytes() == original
    assert result['selected_packet_count'] == 2
    assert result['excluded_non_ipv4_ethertypes'] == {'0x88a2': 1}
    assert result['derived_packet_audit']['ipv4_tcp_udp'] == 2
    with RawPcapReader(str(source)) as r: raw_original = [raw for raw, _ in r]
    with RawPcapReader(str(out / 'ipv4_tcp_udp_only.pcap')) as r: raw_derived = [raw for raw, _ in r]
    assert raw_derived == [raw_original[0], raw_original[2]]
    with (out / 'packet_index.csv').open(newline='') as f:
        assert list(csv.reader(f)) == [['derived_packet_number','original_packet_number'],['1','1'],['2','3']]
    assert json.loads((out / 'derivation.json').read_text())['source_sha256'] == result['source_sha256']
    with pytest.raises(FileExistsError):
        derive(source, out)


def test_fragments_fail_closed_before_output_is_created(tmp_path):
    source = tmp_path / 'fragment.pcap'
    mac = dict(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')
    frags = fragment(IP(src='192.0.2.1',dst='198.51.100.1')/UDP(sport=1,dport=2)/Raw(b'x'*64), fragsize=24)
    wrpcap(str(source), [Ether(**mac)/x for x in frags])
    out = tmp_path / 'result'
    with pytest.raises(ValueError, match='ipv4_fragment'):
        derive(source, out)
    assert not out.exists()


def test_rejects_short_frame():
    with pytest.raises(ValueError):
        outer_ethertype(b'\x00' * 13)
