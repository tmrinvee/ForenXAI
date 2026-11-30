"""Create a synthetic same-tuple UDP timeout fixture; never overwrite files."""
from argparse import ArgumentParser
from decimal import Decimal
from pathlib import Path

from scapy.all import Ether, IP, PcapWriter, Raw, UDP

parser = ArgumentParser(description=__doc__)
parser.add_argument('output', type=Path)
args = parser.parse_args()
if args.output.exists():
    parser.error('output already exists')
with PcapWriter(str(args.output), sync=True) as writer:
    for timestamp in ('1700000300.000000', '1700000421.000000'):
        packet = (Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')
                  / IP(src='192.0.2.40', dst='198.51.100.40')
                  / UDP(sport=50040, dport=53) / Raw(b'a'))
        packet.time = Decimal(timestamp)
        writer.write(packet)
