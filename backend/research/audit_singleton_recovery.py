#!/usr/bin/env python3
"""Compare candidate and original flow CSVs against independently counted PCAP records.

Research diagnostic only: matching counts do not establish packet membership,
feature correctness, labels, or suitability for training.
"""
from __future__ import annotations
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
from common_cic_extractor import audit_pcap, sha256


def read_flows(path):
    with Path(path).open(newline='', encoding='utf-8-sig') as f:
        reader = csv.reader(f)
        header = next(reader)
        if len(header) != len(set(header)):
            raise ValueError('duplicate column names')
        for col in ('Total Fwd Packet', 'Total Bwd packets', 'Protocol'):
            if col not in header:
                raise ValueError(f'missing column: {col}')
        rows = []
        for row in reader:
            if len(row) != len(header):
                raise ValueError('malformed row')
            values = [row[header.index(c)].strip() for c in ('Total Fwd Packet', 'Total Bwd packets')]
            if any(not s.isascii() or not s.isdigit() for s in values):
                raise ValueError('invalid packet count')
            if row[header.index('Protocol')].strip() not in ('6', '17'):
                raise ValueError('unsupported output protocol')
            rows.append(tuple(row))
    return header, rows


def audit(capture, original, candidate):
    paths = [Path(p).resolve(strict=True) for p in (capture, original, candidate)]
    hashes = [sha256(p) for p in paths]
    packets = audit_pcap(paths[0])
    if any(packets[x] for x in ('truncated_packets','malformed','ipv4_fragment','ipv4_other','non_ipv4')):
        raise ValueError('unsupported capture packets')
    header, old = read_flows(paths[1])
    new_header, new = read_flows(paths[2])
    if header != new_header:
        raise ValueError('flow headers differ')
    idx = [header.index('Total Fwd Packet'), header.index('Total Bwd packets')]
    def packet_count(rows):
        return sum(int(row[idx[0]]) + int(row[idx[1]]) for row in rows)
    added = Counter(new) - Counter(old)
    removed = Counter(old) - Counter(new)
    added_one_packet = sum(n for row, n in added.items() if sum(int(row[i]) for i in idx) == 1)
    if [sha256(p) for p in paths] != hashes:
        raise ValueError('inputs changed during audit')
    return {
        'inputs': [{'path': str(p), 'sha256': h} for p,h in zip(paths,hashes)],
        'input_packet_audit': packets,
        'original_flow_rows': len(old), 'candidate_flow_rows': len(new),
        'original_flow_packet_count': packet_count(old), 'candidate_flow_packet_count': packet_count(new),
        'added_rows': sum(added.values()), 'removed_rows': sum(removed.values()),
        'added_single_packet_rows': added_one_packet,
        'limitations': 'Counts and row equality do not prove packet-to-flow membership, feature correctness, labels, or general validation.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', type=Path, required=True)
    parser.add_argument('--original', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.capture, args.original, args.candidate)
    with args.output.open('x') as output:
        json.dump(result, output, indent=2, allow_nan=False)
        output.write('\n')
    print(json.dumps(result, indent=2))

if __name__ == '__main__':
    main()
