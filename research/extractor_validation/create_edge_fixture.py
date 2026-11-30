import argparse
from pathlib import Path
from decimal import Decimal
from scapy.all import Ether, IP, IPv6, UDP, TCP, Raw, PcapWriter, fragment
p = []
def add(t, pkt):
    pkt.time = Decimal(t); p.append(pkt)
add('1700000100.000000', Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src='192.0.2.10',dst='198.51.100.10')/UDP(sport=50001,dport=53)/Raw(b'a'))
add('1700000101.000000', Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src='192.0.2.11',dst='198.51.100.11')/TCP(sport=50002,dport=443,flags='S'))
add('1700000102.000000', Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IPv6(src='2001:db8::1',dst='2001:db8::2')/UDP(sport=50003,dport=53)/Raw(b'b'))
for i, ip in enumerate(fragment(IP(src='192.0.2.12',dst='198.51.100.12')/UDP(sport=50004,dport=53)/Raw(b'x'*48), fragsize=24)):
    add(str(Decimal('1700000103.000000') + Decimal(i)/10), Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/ip)
parser = argparse.ArgumentParser(description='Generate the synthetic edge-case PCAP at a new path')
parser.add_argument('output', type=Path)
args = parser.parse_args()
if args.output.exists():
    parser.error('output already exists')
with PcapWriter(str(args.output), sync=True) as writer:
    for packet in p: writer.write(packet)
print('packet records',len(p))
