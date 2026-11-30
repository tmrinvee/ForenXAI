#!/usr/bin/env python3
"""Compare two flow CSVs on explicit, identical identity and feature columns.

Use only after establishing equivalent flow identities, directions, timestamps,
units, and schema mappings independently. An equal output on finite fixtures is
not a proof of extractor equivalence. Intended for small validation fixtures.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def read_rows(path, keys, features):
    required = set(keys) | set(features)
    rows = {}
    with path.open(newline='', encoding='utf-8-sig') as f:
        reader = csv.reader(f)
        try:
            header = [x.strip() for x in next(reader)]
        except StopIteration as exc:
            raise ValueError(f'{path}: empty file') from exc
        missing = required - set(header)
        if missing:
            raise ValueError(f'{path}: missing columns: {sorted(missing)}')
        indexes = {name: [i for i, col in enumerate(header) if col == name] for name in required}
        for line, values in enumerate(reader, 2):
            if len(values) != len(header):
                raise ValueError(f'{path}: row {line} has {len(values)} values, expected {len(header)}')
            row = {}
            for name, indices in indexes.items():
                items = [values[i].strip() for i in indices]
                if len(set(items)) != 1:
                    raise ValueError(f'{path}: row {line} has conflicting duplicate column {name}')
                row[name] = items[0]
            key = tuple(row[name] for name in keys)
            if any(not item for item in key):
                raise ValueError(f'{path}: row {line} has empty identity')
            if key in rows:
                raise ValueError(f'{path}: duplicate identity {key}; provide a complete unique flow key')
            rows[key] = row
    return rows


def compare(left, right, keys, features, abs_tol=1e-9, rel_tol=1e-9):
    if not keys or not features or len(set(keys)) != len(keys) or len(set(features)) != len(features):
        raise ValueError('unique, nonempty identity and feature column lists are required')
    if not all(math.isfinite(x) and x >= 0 for x in (abs_tol, rel_tol)):
        raise ValueError('tolerances must be finite and nonnegative')
    before = [sha256(left), sha256(right)]
    a, b = read_rows(left, keys, features), read_rows(right, keys, features)
    after = [sha256(left), sha256(right)]
    if before != after:
        raise ValueError('input changed during comparison')
    common = a.keys() & b.keys()
    results = []
    for feature in features:
        unequal, invalid, max_abs = 0, 0, 0.0
        for key in common:
            try:
                x, y = float(a[key][feature]), float(b[key][feature])
                if not (math.isfinite(x) and math.isfinite(y)):
                    raise ValueError('nonfinite')
            except ValueError:
                invalid += 1
                continue
            diff = abs(x-y)
            max_abs = max(max_abs, diff)
            unequal += not math.isclose(x, y, rel_tol=rel_tol, abs_tol=abs_tol)
        results.append({'feature': feature, 'unequal': unequal, 'invalid': invalid, 'max_absolute_difference': max_abs})
    summary = {'left_sha256': before[0], 'right_sha256': before[1],
               'keys': keys, 'features': features, 'absolute_tolerance': abs_tol, 'relative_tolerance': rel_tol,
               'left_rows': len(a), 'right_rows': len(b), 'matched_rows': len(common),
               'left_only_rows': len(a.keys()-b.keys()), 'right_only_rows': len(b.keys()-a.keys()),
               'feature_results': results,
               'scope': 'Finite fixtures only. Matching rows do not establish equivalent packet membership or extractor validity.'}
    summary['equal_on_fixture'] = bool(common) and not summary['left_only_rows'] and not summary['right_only_rows'] and all(
        r['unequal'] == 0 and r['invalid'] == 0 for r in results)
    return summary


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('left', type=Path); p.add_argument('right', type=Path)
    p.add_argument('--key', action='append', required=True, help='Exact shared identity column; repeat for each')
    p.add_argument('--feature', action='append', required=True, help='Exact shared numerical column; repeat for each')
    p.add_argument('--absolute-tolerance', type=float, default=1e-9)
    p.add_argument('--relative-tolerance', type=float, default=1e-9)
    p.add_argument('--output', type=Path, required=True, help='New JSON file; never overwritten')
    args = p.parse_args()
    try:
        result = compare(args.left, args.right, args.key, args.feature, args.absolute_tolerance, args.relative_tolerance)
        with args.output.open('x', encoding='utf-8') as f:
            json.dump(result, f, indent=2); f.write('\n')
    except (ValueError, OSError) as exc:
        p.exit(2, f'Comparison refused: {exc}\n')
    print(json.dumps(result, indent=2))
    return 0 if result['equal_on_fixture'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
