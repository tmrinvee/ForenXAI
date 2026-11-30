#!/usr/bin/env python3
"""Descriptive audit of numerical CICFlowMeter features; never fit or select a model.

Only use development captures. Do not use this exploratory audit to select
features using validation, test or external data. No labels are read or inferred.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
from pathlib import Path

import numpy as np
import pandas as pd

# Pinned to the names emitted by the local CICFlowMeter prototype. The extractor
# has NOT been validated; field names do not prove that units or semantics match.
FEATURES = (
    'Flow Duration', 'Total Fwd Packet', 'Total Bwd packets', 'Total Length of Fwd Packet',
    'Total Length of Bwd Packet', 'Fwd Packet Length Max', 'Fwd Packet Length Min',
    'Fwd Packet Length Mean', 'Fwd Packet Length Std', 'Bwd Packet Length Max',
    'Bwd Packet Length Min', 'Bwd Packet Length Mean', 'Bwd Packet Length Std',
    'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max',
    'Flow IAT Min', 'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max',
    'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max',
    'Bwd IAT Min', 'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags',
    'Fwd Header Length', 'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s',
    'Packet Length Min', 'Packet Length Max', 'Packet Length Mean', 'Packet Length Std',
    'Packet Length Variance', 'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count',
    'PSH Flag Count', 'ACK Flag Count', 'URG Flag Count', 'CWR Flag Count',
    'ECE Flag Count', 'Down/Up Ratio', 'Average Packet Size', 'Fwd Segment Size Avg',
    'Bwd Segment Size Avg', 'Fwd Bytes/Bulk Avg', 'Fwd Packet/Bulk Avg',
    'Fwd Bulk Rate Avg', 'Bwd Bytes/Bulk Avg', 'Bwd Packet/Bulk Avg',
    'Bwd Bulk Rate Avg', 'Subflow Fwd Packets', 'Subflow Fwd Bytes',
    'Subflow Bwd Packets', 'Subflow Bwd Bytes', 'FWD Init Win Bytes',
    'Bwd Init Win Bytes', 'Fwd Act Data Pkts', 'Fwd Seg Size Min', 'Active Mean',
    'Active Std', 'Active Max', 'Active Min', 'Idle Mean', 'Idle Std', 'Idle Max', 'Idle Min',
)
EXCLUDED = ('Flow ID', 'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol', 'Timestamp', 'Label')


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def empty_stats():
    return {name: {'missing': 0, 'nonfinite': 0, 'malformed': 0, 'finite': 0,
                   'min': None, 'max': None} for name in FEATURES}


def update_stats(stats, data):
    for feature in FEATURES:
        raw = data[feature].str.strip()
        missing = raw.eq('') | raw.str.lower().isin(('nan', 'na', 'null', 'none'))
        number = pd.to_numeric(raw.mask(missing), errors='coerce')
        malformed = number.isna() & ~missing
        vals = number.to_numpy(dtype='float64', na_value=np.nan)
        finite = np.isfinite(vals)
        nonfinite = ~finite & ~missing.to_numpy() & ~malformed.to_numpy()
        s = stats[feature]
        s['missing'] += int(missing.sum())
        s['malformed'] += int(malformed.sum())
        s['nonfinite'] += int(nonfinite.sum())
        s['finite'] += int(finite.sum())
        if finite.any():
            lo, hi = float(vals[finite].min()), float(vals[finite].max())
            s['min'] = lo if s['min'] is None else min(s['min'], lo)
            s['max'] = hi if s['max'] is None else max(s['max'], hi)


def finish(stats):
    for s in stats.values():
        s['constant_among_finite'] = s['finite'] > 0 and s['min'] == s['max']
    return stats


def audit(paths, chunksize=20000):
    if not paths or chunksize <= 0:
        raise ValueError('at least one input and a positive chunk size are required')
    paths = [Path(p).resolve(strict=True) for p in paths]
    if len(set(paths)) != len(paths):
        raise ValueError('duplicate input paths')
    combined = empty_stats()
    captures = []
    for path in paths:
        before = sha256(path)
        # Parse the raw header before pandas can silently rename duplicate fields.
        import csv
        with path.open(newline='', encoding='utf-8-sig') as f:
            header = next(csv.reader(f), None)
        if not header or len(header) != len(set(header)):
            raise ValueError(f'{path}: empty or duplicate column names')
        missing = set(FEATURES) - set(header)
        if missing:
            raise ValueError(f'{path}: missing expected feature(s): {sorted(missing)}')
        stats = empty_stats()
        rows = 0
        for frame in pd.read_csv(path, usecols=list(FEATURES), dtype=str,
                                 keep_default_na=False, chunksize=chunksize):
            rows += len(frame)
            update_stats(stats, frame)
            update_stats(combined, frame)
        if sha256(path) != before:
            raise ValueError(f'{path}: changed while being read')
        captures.append({'input': str(path), 'sha256': before, 'rows': rows, 'features': finish(stats)})
    return {'audit_program_sha256': sha256(Path(__file__)),
            'versions': {'python': platform.python_version(), 'numpy': np.__version__, 'pandas': pd.__version__},
            'scope': 'Exploratory development captures only, not a fitted preprocessing artifact or label verification.',
            'warning': 'Prototype extractor is unvalidated. Inputs are not confirmed independent training partitions.',
            'excluded_identifiers_and_metadata': list(EXCLUDED),
            'candidate_feature_order': list(FEATURES), 'rows': sum(c['rows'] for c in captures),
            'captures': captures, 'aggregate_features': finish(combined)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inputs', nargs='+', type=Path)
    p.add_argument('--chunksize', type=int, default=20000)
    p.add_argument('--output', type=Path, required=True, help='New JSON file; never overwritten')
    args = p.parse_args()
    try:
        result = audit(args.inputs, args.chunksize)
        with args.output.open('x', encoding='utf-8') as f:
            json.dump(result, f, indent=2, allow_nan=False)
            f.write('\n')
    except (ValueError, OSError, pd.errors.ParserError) as exc:
        p.exit(2, f'Feature audit refused: {exc}\n')
    print(f"Audited {result['rows']} flows from {len(result['captures'])} captures; wrote {args.output}")


if __name__ == '__main__':
    main()
