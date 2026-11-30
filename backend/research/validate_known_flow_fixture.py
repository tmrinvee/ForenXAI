#!/usr/bin/env python3
"""Check selected flow features against an independently specified packet fixture.

Only the exact synthetic PCAP used to create these expectations is accepted.
Passing does not validate other captures, feature columns or the extractor.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path

CAPTURE_SHA256 = '1f60c05e8684b8b98f44f81f1f5716810222def6981f6161f4140ce3c15f69ea'
KEYS = ('Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol')
EXPECTED = {
    ('192.0.2.1', '50000', '198.51.100.10', '443', '6'): {
        'Flow Duration': 300000, 'Total Fwd Packet': 2, 'Total Bwd packets': 2,
        'Total Length of Fwd Packet': 6, 'Total Length of Bwd Packet': 3,
        'Fwd Header Length': 40, 'Bwd Header Length': 40,
        'Flow Bytes/s': 30, 'Flow Packets/s': 4 / .3,
    },
    ('192.0.2.2', '53000', '198.51.100.53', '53', '17'): {
        'Flow Duration': 300000, 'Total Fwd Packet': 2, 'Total Bwd packets': 2,
        'Total Length of Fwd Packet': 4, 'Total Length of Bwd Packet': 6,
        'Fwd Header Length': 16, 'Bwd Header Length': 16,
        'Flow Bytes/s': 10 / .3, 'Flow Packets/s': 4 / .3,
    },
}


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def validate(capture, output):
    capture, output = Path(capture), Path(output)
    input_hash, output_hash = sha256(capture), sha256(output)
    if input_hash != CAPTURE_SHA256:
        raise ValueError('Fixture capture hash differs from the independently specified capture')
    with output.open(newline='', encoding='utf-8-sig') as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if not header or len(header) != len(set(header)):
            raise ValueError('Missing or duplicate output column names')
        needed = set(KEYS) | set(next(iter(EXPECTED.values())))
        if not needed <= set(header):
            raise ValueError(f'Missing required columns: {sorted(needed - set(header))}')
        rows = list(reader)
    if any(len(row) != len(header) for row in rows):
        raise ValueError('Malformed output row')
    lookup = {name: i for i, name in enumerate(header)}
    seen = set()
    comparisons = []
    for row in rows:
        key = tuple(row[lookup[k]].strip() for k in KEYS)
        if key not in EXPECTED or key in seen:
            raise ValueError(f'Unexpected or repeated fixture flow: {key}')
        seen.add(key)
        for feature, expected in EXPECTED[key].items():
            try:
                actual = float(row[lookup[feature]])
            except ValueError as exc:
                raise ValueError(f'{key}: {feature} is nonnumeric') from exc
            passed = math.isfinite(actual) and math.isclose(actual, expected, rel_tol=1e-6, abs_tol=1e-8)
            comparisons.append({'flow': list(key), 'feature': feature, 'expected': expected,
                                'actual': actual if math.isfinite(actual) else None, 'passed': passed})
    if seen != set(EXPECTED):
        raise ValueError('Missing one or more expected fixture flows')
    if sha256(capture) != input_hash or sha256(output) != output_hash:
        raise ValueError('Inputs changed during validation')
    return {'capture_sha256': input_hash, 'flow_csv_sha256': output_hash,
            'expected_flow_count': len(EXPECTED), 'actual_flow_count': len(rows),
            'checks': len(comparisons), 'failed_checks': sum(not c['passed'] for c in comparisons),
            'results': comparisons,
            'scope': 'Synthetic Ethernet IPv4 TCP/UDP fixture; selected columns only. Does not validate other protocols, flow boundaries, packet memberships, timeouts or real-world data.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capture', type=Path, required=True)
    p.add_argument('--flows', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True, help='New JSON file; never overwritten')
    a = p.parse_args()
    result = validate(a.capture, a.flows)
    with a.output.open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write('\n')
    print(f"{result['checks'] - result['failed_checks']}/{result['checks']} checks passed; report: {a.output}")
    return 1 if result['failed_checks'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
