#!/usr/bin/env python3
"""Create an auditable research derivative retaining IPv4 TCP/UDP Ethernet records.

Only complete classic Ethernet PCAP with no IPv4 fragments, unsupported IPv4
protocols, malformed frames, or truncated records is accepted. Other EtherTypes
are excluded and counted, never silently treated as analyzed. Original evidence
is not modified. This does not validate features, traffic coverage, or labels.
"""
from __future__ import annotations
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import struct

from research.common_cic_extractor import audit_pcap, sha256


def outer_ethertype(frame):
    if len(frame) < 14:
        raise ValueError('short Ethernet frame')
    et = int.from_bytes(frame[12:14], 'big')
    pos = 14
    while et in (0x8100, 0x88a8, 0x9100):
        if len(frame) < pos + 4:
            raise ValueError('short VLAN frame')
        et = int.from_bytes(frame[pos+2:pos+4], 'big')
        pos += 4
    return et


def derive(source, output):
    source = Path(source).resolve(strict=True)
    output = Path(output).resolve()
    if output == source or source.is_relative_to(output):
        raise ValueError('output cannot contain source')
    initial_hash = sha256(source)
    pre = audit_pcap(source)
    forbidden = {k: pre[k] for k in ('truncated_packets', 'malformed', 'ipv4_fragment', 'ipv4_other') if pre[k]}
    if forbidden:
        raise ValueError('unsupported or incomplete IPv4 input: ' + json.dumps(forbidden, sort_keys=True))
    if not pre['ipv4_tcp_udp']:
        raise ValueError('no supported IPv4 TCP/UDP records')
    output.mkdir(parents=True, exist_ok=False)
    capture = output / 'ipv4_tcp_udp_only.pcap'
    mapping = output / 'packet_index.csv'
    excluded = Counter()
    selected = 0
    with source.open('rb') as inp, capture.open('xb') as out, mapping.open('x', newline='') as index:
        header = inp.read(24)
        endian = '<' if header[:4] == b'\xd4\xc3\xb2\xa1' else '>'
        snaplen = struct.unpack(endian + 'I', header[16:20])[0]
        out.write(header)
        writer = csv.writer(index)
        writer.writerow(('derived_packet_number', 'original_packet_number'))
        original_number = 0
        while True:
            record = inp.read(16)
            if not record:
                break
            if len(record) != 16:
                raise ValueError('incomplete record header')
            _, _, incl, original_length = struct.unpack(endian + 'IIII', record)
            if incl > snaplen or incl > original_length:
                raise ValueError('invalid record length; discard output')
            frame = inp.read(incl)
            if len(frame) != incl:
                raise ValueError('incomplete record data')
            original_number += 1
            et = outer_ethertype(frame)
            if et != 0x0800:
                excluded[f'0x{et:04x}'] += 1
                continue
            selected += 1
            out.write(record)
            out.write(frame)
            writer.writerow((selected, original_number))
    if sha256(source) != initial_hash:
        raise ValueError('source changed during derivation; discard output')
    post = audit_pcap(capture)
    if (original_number != pre['packets'] or selected != pre['ipv4_tcp_udp'] or
        sum(excluded.values()) != pre['non_ipv4'] or post['ipv4_tcp_udp'] != selected or
        any(post[k] for k in ('truncated_packets', 'malformed', 'ipv4_fragment', 'ipv4_other', 'non_ipv4'))):
        raise ValueError('derived accounting failed; discard output')
    result = {'source_path': str(source), 'source_sha256': initial_hash, 'source_packet_audit': pre,
              'derived_file': capture.name, 'derived_sha256': sha256(capture), 'derived_packet_audit': post,
              'packet_index_file': mapping.name, 'packet_index_sha256': sha256(mapping),
              'selected_packet_count': selected, 'excluded_non_ipv4_ethertypes': dict(sorted(excluded.items())),
              'scope': 'Only retained IPv4 TCP/UDP traffic; non-IPv4 traffic is excluded. '
                       'Not validated for model training, feature correctness, label truth or forensic conclusions.'}
    (output / 'derivation.json').write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capture', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    args = p.parse_args()
    print(json.dumps(derive(args.capture, args.output), indent=2))

if __name__ == '__main__':
    main()
