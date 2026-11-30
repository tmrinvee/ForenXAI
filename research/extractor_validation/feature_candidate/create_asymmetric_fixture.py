"""Create a tiny Ethernet IPv4 UDP flow with 2 forward and 1 reverse packet."""
from decimal import Decimal
from pathlib import Path
import argparse
from scapy.all import Ether, IP, UDP, Raw, PcapWriter

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('output', type=Path)
a = p.parse_args()
if a.output.exists():
    p.error('output exists')
packets = [
    Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')/IP(src='192.0.2.20', dst='198.51.100.20')/UDP(sport=53000, dport=53)/Raw(b'A'),
    Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')/IP(src='192.0.2.20', dst='198.51.100.20')/UDP(sport=53000, dport=53)/Raw(b'BC'),
    Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')/IP(src='198.51.100.20', dst='192.0.2.20')/UDP(sport=53, dport=53000)/Raw(b'DEF'),
]
for i, packet in enumerate(packets):
    packet.time = Decimal('1700000000') + Decimal(i)/10
with PcapWriter(str(a.output), sync=True) as writer:
    for packet in packets:
        writer.write(packet)
print('Wrote 3 packets: 2 forward and 1 reverse')
