"""Packet links must use the outer IP datagram, not traffic inside it."""

import pytest

pytest.importorskip('scapy')

from scapy.all import Ether, ICMP, IP, IPv6, IPv6ExtHdrHopByHop, TCP, UDP, wrpcap

from app.services.pcap_service import extract_packets


def test_pcap_extracts_only_outer_ip_and_transport_headers(tmp_path):
    capture = tmp_path / 'outer-headers.pcap'
    ethernet = lambda: Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')
    wrpcap(str(capture), [
        ethernet() / IP(src='192.0.2.1', dst='192.0.2.2') / TCP(sport=1234, dport=443),
        # ICMP errors can include the IP and TCP headers of the rejected packet.
        ethernet() / IP(src='198.51.100.1', dst='198.51.100.2') / ICMP(type=3) /
        IP(src='192.0.2.1', dst='192.0.2.2') / TCP(sport=1234, dport=443),
        # The inner IPv4/TCP flow must not replace an IPv6 tunnel's addresses.
        ethernet() / IPv6(src='2001:db8::1', dst='2001:db8::2') /
        IP(src='192.0.2.1', dst='192.0.2.2') / TCP(sport=1234, dport=443),
        ethernet() / IPv6(src='2001:db8::3', dst='2001:db8::4') /
        IPv6ExtHdrHopByHop() / UDP(sport=53, dport=4321),
    ])

    ordinary, icmp, tunnel, extension = extract_packets(capture)
    assert (ordinary['protocol'], ordinary['source_port'], ordinary['destination_port']) == ('TCP', 1234, 443)
    assert (icmp['source_ip'], icmp['destination_ip'], icmp['protocol_number']) == ('198.51.100.1', '198.51.100.2', 1)
    assert (icmp['protocol'], icmp['source_port'], icmp['destination_port']) == ('OTHER', None, None)
    assert (tunnel['source_ip'], tunnel['destination_ip'], tunnel['protocol_number']) == ('2001:db8::1', '2001:db8::2', 4)
    assert (tunnel['protocol'], tunnel['source_port'], tunnel['destination_port']) == ('OTHER', None, None)
    assert (extension['protocol_number'], extension['source_port'], extension['destination_port']) == (17, 53, 4321)
