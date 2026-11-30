#!/usr/bin/env python3
"""Independently check selected payload statistics on two fixed packet fixtures.

Diagnostic only: does not validate CICFlowMeter or its model-feature semantics.
"""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / 'research/extractor_validation'
FILES = {
    'known_pcap': (DATA / 'tcp_udp_known_flows.pcap', '1f60c05e8684b8b98f44f81f1f5716810222def6981f6161f4140ce3c15f69ea'),
    'asymmetric_pcap': (DATA / 'feature_candidate/asymmetric.pcap', 'bae826dcd92f9b007c3f5f0a460836e96e3e0e8fdfa9d4ddbbdbc349a2ace6b4'),
}
KEY = ('Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol')
# Packet payloads and direction were separately specified in fixture scripts.
# Standard deviation and variance here use sample variance (n-1).
EXPECTED = {
    ('known', ('192.0.2.1', '50000', '198.51.100.10', '443', '6')): {
        'Packet Length Mean': 9/4, 'Packet Length Std': math.sqrt(35/12),
        'Packet Length Variance': 35/12, 'Average Packet Size': 9/4,
        'Fwd Act Data Pkts': 2, 'Down/Up Ratio': 1, 'Bwd PSH Flags': 1,
    },
    ('known', ('192.0.2.2', '53000', '198.51.100.53', '53', '17')): {
        'Packet Length Mean': 10/4, 'Packet Length Std': math.sqrt(5/3),
        'Packet Length Variance': 5/3, 'Average Packet Size': 10/4,
        'Fwd Act Data Pkts': 2, 'Down/Up Ratio': 1,
    },
    ('asymmetric', ('192.0.2.20', '53000', '198.51.100.20', '53', '17')): {
        'Packet Length Mean': 2, 'Packet Length Std': 1,
        'Packet Length Variance': 1, 'Average Packet Size': 2,
        'Fwd Act Data Pkts': 2, 'Down/Up Ratio': .5,
    },
}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inspect(known_flows, asymmetric_flows):
    for path, expected in FILES.values():
        if digest(path) != expected:
            raise ValueError(f'fixture hash mismatch: {path}')
    checks = []
    for label, path in [('known', known_flows), ('asymmetric', asymmetric_flows)]:
        with Path(path).open(newline='', encoding='utf-8-sig') as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)):
                raise ValueError('missing or duplicated header')
            seen = set()
            for row in reader:
                key = tuple(row[k] for k in KEY)
                if (label, key) not in EXPECTED or key in seen:
                    raise ValueError(f'unexpected or duplicate flow: {key}')
                seen.add(key)
                for feature, expected in EXPECTED[label, key].items():
                    actual = float(row[feature])
                    checks.append({'fixture': label, 'flow': key, 'feature': feature,
                                   'expected': expected, 'actual': actual if math.isfinite(actual) else None,
                                   'passed': math.isfinite(actual) and math.isclose(actual, expected, rel_tol=1e-9, abs_tol=1e-9)})
            expected_keys = {key for name, key in EXPECTED if name == label}
            if seen != expected_keys:
                raise ValueError(f'missing expected {label} flows')
    return {'checks': len(checks), 'passed': sum(c['passed'] for c in checks),
            'failed': sum(not c['passed'] for c in checks),
            'csv_sha256': {'known': digest(known_flows), 'asymmetric': digest(asymmetric_flows)},
            'results': checks}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--known', required=True, type=Path)
    parser.add_argument('--asymmetric', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = inspect(args.known, args.asymmetric)
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write('\n')
    print(f"{result['passed']}/{result['checks']} mathematical checks passed; {args.output}")
    return 0 if not result['failed'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
