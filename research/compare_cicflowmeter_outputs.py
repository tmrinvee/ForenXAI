#!/usr/bin/env python3
"""Compare two CICFlowMeter exports row by row; this does not verify labels."""
import argparse
import hashlib
import json
from pathlib import Path

import pandas as pd


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def compare(left, right):
    a = pd.read_csv(left, low_memory=False)
    b = pd.read_csv(right, low_memory=False)
    report = {'left_sha256': sha256(left), 'right_sha256': sha256(right),
              'left_shape': list(a.shape), 'right_shape': list(b.shape),
              'same_ordered_headers': a.columns.equals(b.columns)}
    if a.shape != b.shape or not a.columns.equals(b.columns):
        report['comparison_complete'] = False
        return report
    columns = [c for c in a.columns if c not in ('Timestamp', 'Label')]
    differences = {}
    for col in columns:
        equal = a[col].eq(b[col]) | (a[col].isna() & b[col].isna())
        if not bool(equal.all()):
            differences[col] = int((~equal).sum())
    report.update(comparison_complete=True, comparison='row-order exact equality after pandas parsing',
                  compared_columns=len(columns), compared_cells=len(a)*len(columns),
                  differing_cells_by_column=differences,
                  label_values_left=a['Label'].value_counts(dropna=False).to_dict(),
                  label_values_right=b['Label'].value_counts(dropna=False).to_dict())
    timestamps_a = pd.to_datetime(a['Timestamp'], errors='coerce')
    timestamps_b = pd.to_datetime(b['Timestamp'], errors='coerce')
    delta = (timestamps_b - timestamps_a).dt.total_seconds()
    report['timestamp_difference_seconds_reference_minus_local'] = {
        'unparsed_rows': int(delta.isna().sum()),
        'counts': {str(k): int(v) for k, v in delta.value_counts().items()}}
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('left', type=Path)
    parser.add_argument('right', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = compare(args.left, args.right)
    serialized = json.dumps(result, indent=2, allow_nan=False) + '\n'
    if args.output:
        args.output.write_text(serialized)
    print(serialized, end='')
