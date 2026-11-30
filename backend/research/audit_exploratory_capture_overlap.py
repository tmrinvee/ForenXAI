"""Audit capture overlap in exploratory split assignments; not a session validation."""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path


def audit(path):
    source = Path(path)
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    with source.open(newline='', encoding='utf-8') as stream:
        reader = csv.DictReader(stream)
        required = {'CaptureID', 'FlowCSVRow', 'Label', 'split'}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError('Missing split-assignment columns')
        rows = list(reader)
    if not rows:
        raise ValueError('Empty assignment file')
    allowed = {'train', 'validation', 'test'}
    if any(not r['CaptureID'] or not r['Label'] or r['split'] not in allowed for r in rows):
        raise ValueError('Missing capture/class or unknown split')
    seen = set()
    for row in rows:
        key = (row['CaptureID'], row['FlowCSVRow'])
        if not row['FlowCSVRow'] or key in seen:
            raise ValueError('Missing or repeated capture/flow row identity')
        seen.add(key)
    captures = {split: {r['CaptureID'] for r in rows if r['split'] == split} for split in allowed}
    train_captures = captures['train']
    counts = collections.Counter((r['Label'], r['CaptureID'], r['split']) for r in rows)
    class_captures = {label: sorted({r['CaptureID'] for r in rows if r['Label'] == label})
                      for label in sorted({r['Label'] for r in rows})}
    return {
        'scope': 'Capture names only; this audit cannot establish independence or verify labels.',
        'split_assignment_sha256': digest,
        'total_rows': len(rows),
        'rows_per_split': {split: sum(r['split'] == split for r in rows) for split in sorted(allowed)},
        'captures_shared_by_all_three_splits': sorted(set.intersection(*captures.values())),
        'test_rows_from_a_training_capture': sum(r['split'] == 'test' and r['CaptureID'] in train_captures for r in rows),
        'capture_ids_per_class': class_captures,
        'counts_by_class_capture_split': [
            {'class': label, 'capture': capture, 'split': split, 'rows': count}
            for (label, capture, split), count in sorted(counts.items())
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('assignments')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    result = audit(args.assignments)
    with Path(args.output).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'counts_by_class_capture_split'}, indent=2))


if __name__ == '__main__':
    main()
