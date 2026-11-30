#!/usr/bin/env python3
"""Audit publisher tactic overlaps by Zeek UID; this does not label any PCAP.

Requires pandas and pyarrow. E.g.:
  python backend/research/audit_uwf_multitactic.py INPUT.parquet OUTPUT.json
"""
import hashlib
import json
from pathlib import Path
import sys

import pandas as pd
import pyarrow.parquet as pq


def audit(path: Path) -> dict:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    table = pq.read_table(path)
    frame = table.to_pandas()
    exfil = frame[frame.label_tactic == 'Exfiltration']
    # Exclude null identifiers; missing values cannot establish shared identity.
    valid = exfil[exfil.uid.notna() & exfil.uid.ne('')]
    overlaps = frame[(frame.uid.notna()) & (frame.uid.isin(valid.uid)) &
                     (frame.label_tactic != 'Exfiltration')]
    label_rows = overlaps.groupby('label_tactic', dropna=False).size().to_dict()
    label_unique_ids = overlaps.groupby('label_tactic', dropna=False).uid.nunique().to_dict()
    fields = [column for column in frame.columns if not column.startswith('label_')]
    comparison = None
    if valid.uid.is_unique:
        pairs = overlaps.merge(valid[fields], on='uid', suffixes=('_other', '_exfil'),
                               validate='many_to_one')
        mismatch = {}
        for field in fields:
            if field == 'uid':
                continue
            left, right = pairs[field + '_other'], pairs[field + '_exfil']
            mismatch[field] = int((~((left == right) | (left.isna() & right.isna()))).sum())
        comparison = {'joined_rows': len(pairs), 'mismatches_by_non_label_field': mismatch}
    return {
        'source_file': str(path), 'source_bytes': path.stat().st_size,
        'source_sha256': digest.hexdigest(), 'source_rows': len(frame),
        'publisher_tactic_counts': {str(k): int(v) for k, v in frame.label_tactic.value_counts(dropna=False).items()},
        'exfiltration_rows': len(exfil),
        'exfiltration_rows_with_missing_uid': len(exfil) - len(valid),
        'exfiltration_distinct_nonmissing_uid': int(valid.uid.nunique()),
        'exfiltration_technique_counts': {str(k): int(v) for k, v in exfil.label_technique.value_counts(dropna=False).items()},
        'exfiltration_binary_label_counts': {str(k): int(v) for k, v in exfil.label_binary.value_counts(dropna=False).items()},
        'other_tactic_rows_sharing_exfil_uid': {str(k): int(v) for k, v in label_rows.items()},
        'exfil_uid_counts_also_seen_with_other_tactics': {str(k): int(v) for k, v in label_unique_ids.items()},
        'non_label_field_comparison': comparison,
        'limitations': ('Publisher Zeek records, not raw packets. UID equality is a diagnostic, not proof of packet identity or ground-truth correctness. '
                        'Class overlaps require an explicitly specified single-label mapping or exclusions; no PCAP links are established.')
    }


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: audit_uwf_multitactic.py INPUT.parquet OUTPUT.json')
    result = audit(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
