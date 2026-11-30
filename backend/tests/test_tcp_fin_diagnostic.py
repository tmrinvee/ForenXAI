"""Check retained outcomes for an explicitly specified reverse-FIN-first fixture."""
import csv
import hashlib
from pathlib import Path

from scapy.all import PcapReader, TCP

ROOT = Path(__file__).resolve().parents[2] / 'research' / 'extractor_validation'


def rows(name):
    with (ROOT / name).open(newline='') as f:
        return list(csv.DictReader(f))


def test_capture_contains_reverse_fin_before_forward_fin():
    path = ROOT / 'tcp_half_close.pcap'
    assert hashlib.sha256(path.read_bytes()).hexdigest() == '6c848c0462a9e30560888c9e2e2a1608f9d4df26defd2933d9bc26876abb70fb'
    with PcapReader(str(path)) as reader:
        packets = list(reader)
    assert len(packets) == 6
    fins = [(str(p['IP'].src), str(p['IP'].dst)) for p in packets if int(p[TCP].flags) & 1]
    assert fins == [('198.51.100.60', '192.0.2.60'), ('192.0.2.60', '198.51.100.60')]


def test_original_and_candidate_behave_differently():
    original = rows('tcp_half_close_original.csv')
    candidate = rows('tcp_half_close_candidate.csv')
    def packet_counts(entries):
        return [(int(r['Total Fwd Packet']), int(r['Total Bwd packets']), int(r['Flow Duration'])) for r in entries]
    assert packet_counts(original) == [(2, 2, 300000), (2, 0, 100000)]
    assert packet_counts(candidate) == [(4, 2, 500000)]
    assert int(candidate[0]['FIN Flag Count']) == 2


def test_retransmission_candidate_keeps_all_seven_packets():
    path = ROOT / 'tcp_fin_retransmit.pcap'
    assert hashlib.sha256(path.read_bytes()).hexdigest() == '3c4a11d6f093f29a340fd50e1a0a01f2d5632c810276b1a0f9c7f586143bb298'
    with PcapReader(str(path)) as reader:
        packets = list(reader)
    assert len(packets) == 7
    assert sum(bool(int(p[TCP].flags) & 1) for p in packets) == 3
    first = rows('tcp_fin_retransmit_first_candidate.csv')
    second = rows('tcp_fin_retransmit_second_candidate.csv')
    def info(flow_rows):
        return [(int(r['Total Fwd Packet']), int(r['Total Bwd packets']), int(r['FIN Flag Count'])) for r in flow_rows]
    assert info(first) == [(4, 2, 2)]
    assert info(second) == [(4, 3, 3)]
