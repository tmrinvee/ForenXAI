"""Checks retained half-close prototype evidence; does not run Java."""
import csv
from pathlib import Path

from scapy.all import IP, TCP, rdpcap

ROOT = Path(__file__).resolve().parents[2] / 'research' / 'extractor_validation'


def rows(name):
    with (ROOT / name).open(newline='') as stream:
        return list(csv.DictReader(stream, skipinitialspace=True))


def test_half_close_pcap_has_one_tuple_and_backward_fin_first():
    packets = rdpcap(str(ROOT / 'tcp_half_close.pcap'))
    assert len(packets) == 6
    assert [str(p[TCP].flags) for p in packets] == ['S', 'SA', 'A', 'FA', 'A', 'FA']
    assert [p[IP].src for p in packets] == ['192.0.2.60', '198.51.100.60',
        '192.0.2.60', '198.51.100.60', '192.0.2.60', '192.0.2.60']
    assert [int(p[TCP].sport) for p in packets] == [50060, 443, 50060, 443, 50060, 50060]
    assert [int(p[TCP].dport) for p in packets] == [443, 50060, 443, 50060, 443, 443]


def test_fin_candidate_changes_observed_flow_boundaries():
    original = rows('tcp_half_close_original.csv')
    candidate = rows('tcp_half_close_candidate.csv')
    assert len(original) == 2
    assert [(int(r['Total Fwd Packet']), int(r['Total Bwd packets']), int(r['FIN Flag Count']))
            for r in original] == [(2, 2, 1), (2, 0, 1)]
    assert len(candidate) == 1
    assert (int(candidate[0]['Total Fwd Packet']), int(candidate[0]['Total Bwd packets']),
            int(candidate[0]['FIN Flag Count']), int(candidate[0]['Flow Duration'])) == (4, 2, 2, 500000)
