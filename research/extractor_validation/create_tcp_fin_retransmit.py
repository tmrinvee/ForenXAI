"""Create a seven-packet reverse-FIN-first flow with a retransmitted FIN at a new path."""
from argparse import ArgumentParser
from decimal import Decimal
from pathlib import Path

from scapy.all import Ether, IP, PcapWriter, TCP

parser = ArgumentParser(description=__doc__)
parser.add_argument('output', type=Path)
args = parser.parse_args()
if args.output.exists():
    parser.error('output already exists')

# Server closes its sending direction first. The client acknowledges the
# half-close and then closes its own sending direction; packets share a tuple.
directions_flags = [('fwd', 'S', 100, 0), ('bwd', 'SA', 500, 101),
                    ('fwd', 'A', 101, 501), ('bwd', 'FA', 501, 101),
                    ('bwd', 'FA', 501, 101), ('fwd', 'A', 101, 502), ('fwd', 'FA', 101, 502)]
with PcapWriter(str(args.output), sync=True) as writer:
    for i, (direction, flags, seq, ack) in enumerate(directions_flags):
        fwd = direction == 'fwd'
        packet = (Ether(src='02:00:00:00:00:01' if fwd else '02:00:00:00:00:02',
                        dst='02:00:00:00:00:02' if fwd else '02:00:00:00:00:01') /
                  IP(src='192.0.2.60' if fwd else '198.51.100.60',
                     dst='198.51.100.60' if fwd else '192.0.2.60') /
                  TCP(sport=50060 if fwd else 443, dport=443 if fwd else 50060,
                      flags=flags, seq=seq, ack=ack))
        packet.time = Decimal('1700000500') + Decimal(i) / Decimal(10)
        writer.write(packet)
