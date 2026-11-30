"""Audit locally extracted TII flows against published CSV rows.

This is a feature-similarity diagnostic, not ground truth, an assignment of
capture identity, or a training-data generator. Timestamp is deliberately
excluded: its timezone, units, precision and capture mapping must be verified
separately. Candidate pairs must be independently reviewed before label use.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

LABEL_COLUMNS = ('Label', 'Traffic Type', 'Traffic Subtype')
IDENTITY_COLUMNS = ('Flow ID', 'Src IP', 'Dst IP')
EXCLUDED_COLUMNS = ('Timestamp', *LABEL_COLUMNS)


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def parse_numeric(frame):
    # CICFlowMeter writes IEEE NaN for undefined numerical features. Accept only
    # explicit NaN spellings, never silently coerce malformed or empty fields.
    if frame.eq('').any().any():
        raise ValueError('empty numeric feature value')
    return frame.replace({'NaN': np.nan, 'nan': np.nan}).apply(pd.to_numeric, errors='raise')


def audit(local_csv, published_zip, output, chunksize=50000):
    if chunksize < 1:
        raise ValueError('chunksize must be positive')
    local_csv, published_zip, output = map(Path, (local_csv, published_zip, output))
    if output.exists():
        raise FileExistsError('output must be a new directory')
    input_hashes = {'local_csv_sha256': sha256(local_csv), 'published_zip_sha256': sha256(published_zip)}
    local = pd.read_csv(local_csv, dtype=str, keep_default_na=False)
    author_header = pd.read_csv(published_zip, nrows=0).columns.tolist()
    fields = [c for c in author_header if c not in EXCLUDED_COLUMNS]
    if not len(local) or any(c not in local.columns for c in fields) or any(c not in author_header for c in LABEL_COLUMNS):
        raise ValueError('local CSV must be nonempty and contain every published non-timestamp feature; author labels required')
    if any(c not in fields for c in IDENTITY_COLUMNS):
        raise ValueError('published CSV lacks identity fields')
    if local['Flow ID'].eq('').any():
        raise ValueError('empty local Flow ID')
    numeric = [c for c in fields if c not in IDENTITY_COLUMNS]
    numeric_local = parse_numeric(local[numeric]).to_numpy(dtype=np.float64)
    lookup = local[list(IDENTITY_COLUMNS)].copy()
    lookup['_local_index'] = np.arange(len(local), dtype=np.int64)
    keys = set(local['Flow ID'])
    pairs = []
    author_rows = 0
    for chunk in pd.read_csv(published_zip, dtype=str, keep_default_na=False, chunksize=chunksize):
        candidate = chunk[chunk['Flow ID'].isin(keys)].copy()
        if not candidate.empty:
            candidate['_published_index'] = candidate.index.to_numpy(dtype=np.int64)
            links = candidate[list(IDENTITY_COLUMNS) + ['_published_index']].merge(
                lookup, on=list(IDENTITY_COLUMNS), how='inner')
            if len(links):
                try:
                    candidate_numeric = parse_numeric(candidate.set_index('_published_index')[numeric])
                except (TypeError, ValueError) as exc:
                    raise ValueError('published candidate has an invalid numeric field') from exc
                published_indices = links['_published_index'].to_numpy(dtype=np.int64)
                local_indices = links['_local_index'].to_numpy(dtype=np.int64)
                values = candidate_numeric.loc[published_indices].to_numpy(dtype=np.float64)
                eq = np.isclose(numeric_local[local_indices], values, rtol=1e-12, atol=1e-12, equal_nan=True).all(axis=1)
                linked = links.loc[eq].copy()
                author_labels = candidate.set_index('_published_index')[list(LABEL_COLUMNS)]
                for local_index, source_index in linked[['_local_index', '_published_index']].itertuples(index=False, name=None):
                    source_labels = author_labels.loc[source_index]
                    pairs.append({'local_row': int(local_index) + 2, 'published_row': int(source_index) + 2,
                                  **{c: str(source_labels[c]) for c in LABEL_COLUMNS}})
        author_rows += len(chunk)
    if sha256(local_csv) != input_hashes['local_csv_sha256'] or sha256(published_zip) != input_hashes['published_zip_sha256']:
        raise ValueError('input changed while reading')
    local_count, source_count = Counter(p['local_row'] for p in pairs), Counter(p['published_row'] for p in pairs)
    for pair in pairs:
        pair['unique_both_sides'] = local_count[pair['local_row']] == 1 and source_count[pair['published_row']] == 1
    matched = {p['local_row'] for p in pairs if p['unique_both_sides']}
    ambiguous = set(local_count) - matched
    summary = {'inputs': input_hashes, 'local_rows': len(local), 'published_rows_scanned': author_rows,
               'candidate_pairs': len(pairs), 'unique_both_sides_local_rows': len(matched),
               'ambiguous_local_rows': len(ambiguous), 'unmatched_local_rows': len(local) - len(matched) - len(ambiguous),
               'compared_fields': fields, 'excluded_fields': list(EXCLUDED_COLUMNS), 'numeric_tolerance': {'rtol': 1e-12, 'atol': 1e-12},
               'limitation': 'Similarity only. No verified capture identity, clock, packet-to-flow provenance, or ground truth. Do not train from candidate labels without independent review.'}
    output.mkdir(parents=True)
    pd.DataFrame(pairs, columns=['local_row', 'published_row', *LABEL_COLUMNS, 'unique_both_sides']).to_csv(output / 'candidate_pairs_for_review.csv', index=False)
    (output / 'summary.json').write_text(json.dumps(summary, indent=2, allow_nan=False) + '\n')
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--local-csv', required=True)
    parser.add_argument('--published-zip', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--chunksize', type=int, default=50000)
    args = parser.parse_args()
    print(json.dumps(audit(args.local_csv, args.published_zip, args.output, args.chunksize), indent=2))


if __name__ == '__main__':
    main()
