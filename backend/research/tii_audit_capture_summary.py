"""Summarize one completed TII candidate audit by local capture and source label.

Counts are feature-similarity candidates only, never verified ground truth.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from research.tii_feature_match_audit import sha256


def summarize(batch, audit, output):
    batch, audit, output = map(Path, (batch, audit, output))
    if output.exists():
        raise FileExistsError('output directory already exists')
    summary = json.loads((audit / 'summary.json').read_text())
    local_csv = batch / 'local_flows.csv'
    if sha256(local_csv) != summary['inputs']['local_csv_sha256']:
        raise ValueError('batch input does not match audit')
    local = pd.read_csv(local_csv, usecols=['audit_capture_id', 'audit_original_row'], dtype={'audit_capture_id': str})
    if local['audit_capture_id'].isna().any():
        raise ValueError('missing capture ID')
    pairs_path = audit / 'candidate_pairs_for_review.csv'
    pairs = pd.read_csv(pairs_path, dtype={'unique_both_sides': 'boolean'})
    if len(pairs):
        indices = pairs['local_row'] - 2
        if ((indices < 0) | (indices >= len(local))).any():
            raise ValueError('candidate row outside batch')
        pairs['capture_id'] = local.iloc[indices]['audit_capture_id'].to_numpy()
        unique_rows = set(indices[pairs['unique_both_sides'].fillna(False)])
        all_rows = set(indices)
        if len(unique_rows) != summary['unique_both_sides_local_rows'] or len(all_rows - unique_rows) != summary['ambiguous_local_rows']:
            raise ValueError('candidate status does not match audit summary')
    else:
        pairs['capture_id'] = pd.Series(dtype='object')
        unique_rows, all_rows = set(), set()
    local['status'] = ['unique_candidate' if i in unique_rows else 'ambiguous' if i in all_rows else 'unmatched' for i in range(len(local))]
    counts = local.groupby(['audit_capture_id', 'status']).size().unstack(fill_value=0)
    counts = counts.reindex(columns=['unique_candidate', 'ambiguous', 'unmatched'], fill_value=0)
    counts['local_flows'] = counts.sum(axis=1)
    label_counts = (pairs[pairs['unique_both_sides'].fillna(False)]
                    .groupby(['capture_id', 'Label', 'Traffic Type', 'Traffic Subtype'], dropna=False).size()
                    .reset_index(name='unique_candidate_flows'))
    output.mkdir(parents=True)
    counts.to_csv(output / 'per_capture.csv')
    label_counts.to_csv(output / 'candidate_source_labels.csv', index=False)
    metadata = {'candidate_pairs_sha256': sha256(pairs_path), 'audit_summary_sha256': sha256(audit / 'summary.json'),
                'batch_csv_sha256': sha256(local_csv),
                'note': 'One-to-one feature matches excluding timestamps; candidate counts and labels are not verified ground truth.'}
    (output / 'summary_metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--batch', required=True)
    parser.add_argument('--audit', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    print(summarize(args.batch, args.audit, args.output))


if __name__ == '__main__':
    main()
