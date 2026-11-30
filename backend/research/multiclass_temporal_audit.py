"""Reconstruct timestamps of the frozen TRUSTLab sample without changing it.

This repeats the source-row priority sampling from multiclass_prepare.py and
summarizes time blocks. Time proximity does not prove capture/session identity.
"""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from multiclass_prepare import open_source, source_parts, sha256


def main(args):
    output = Path(args.output)
    if output.exists():
        raise FileExistsError(output)
    root = Path(args.source_dir)
    manifest_path = Path(args.sample_dir) / 'manifest.json'
    manifest = json.loads(manifest_path.read_text())
    for label in manifest['classes']:
        paths = source_parts(root, label)
        expected = {f['name']: f['sha256'] for f in manifest['per_class_sources'][label]['files']}
        if {p.name: sha256(p) for p in paths} != expected:
            raise ValueError(f'Source hashes differ for {label}')
    sampled_frames = []
    for label in manifest['classes']:
        print('Auditing', label, flush=True)
        seed = int.from_bytes(hashlib.sha256(f"{manifest['random_seed']}:{label}".encode()).digest()[:8], 'big')
        rng = np.random.default_rng(seed)
        chosen = None
        seen = 0
        with open_source(source_parts(root, label)) as source:
            for chunk in pd.read_csv(source, usecols=['Timestamp'], chunksize=30000, low_memory=False):
                seen += len(chunk)
                chunk['_priority'] = rng.random(len(chunk))
                if len(chunk) > manifest['max_sampled_rows_per_class']:
                    chunk = chunk.nsmallest(manifest['max_sampled_rows_per_class'], '_priority')
                chosen = chunk if chosen is None else pd.concat([chosen, chunk], ignore_index=True).nsmallest(manifest['max_sampled_rows_per_class'], '_priority')
        if seen != manifest['per_class_sources'][label]['available_rows'] or len(chosen) != manifest['per_class_sources'][label]['sampled_rows']:
            raise ValueError(f'Source row count mismatch for {label}')
        chosen = chosen.assign(Label=label)
        sampled_frames.append(chosen)
    df = pd.concat(sampled_frames, ignore_index=True)
    df['Timestamp'] = pd.to_numeric(df['Timestamp'], errors='coerce')
    df['datetime'] = pd.to_datetime(df['Timestamp'], unit='s', utc=True, errors='coerce')
    if df.datetime.isna().any():
        raise ValueError('Unexpected timestamps')
    per_class = {}
    for label, rows in df.groupby('Label'):
        per_class[label] = {'rows':len(rows), 'first_utc':rows.datetime.min().isoformat(), 'last_utc':rows.datetime.max().isoformat(),
                            'distinct_utc_days':int(rows.datetime.dt.floor('D').nunique()),
                            'distinct_utc_hours':int(rows.datetime.dt.floor('h').nunique()),
                            'distinct_utc_minutes':int(rows.datetime.dt.floor('min').nunique())}
    df['day'] = df.datetime.dt.strftime('%Y-%m-%d')
    day_counts = df.groupby(['day', 'Label']).size().unstack(fill_value=0)
    report = {'sample_manifest_sha256': sha256(manifest_path), 'source_verified': True,
              'method': 'Replay exact source-row priority sampling with original seed, class cap and chunk size; timestamps only.',
              'limitations': ['Timestamps grouped by UTC bins are only temporal proxies, not capture IDs.',
                  'Class files may aggregate one or more events, so disjoint bins do not ensure independent campaigns or networks.',
                  'Datetime interpretation assumes Unix seconds; source metadata must be verified.',
                  'This is a data feasibility audit, not a performance evaluation.'],
              'rows': len(df), 'per_class':per_class,
              'day_by_class': {day:{label:int(v) for label,v in counts.items() if v} for day, counts in day_counts.to_dict(orient='index').items()}}
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x') as f:
        json.dump(report,f,indent=2,allow_nan=False)
        f.write('\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-dir', default='datasets/TRUSTLab')
    p.add_argument('--sample-dir', default='backend/research/runs/trustlab_multiclass_sample_v2')
    p.add_argument('--output', default='backend/research/runs/trustlab_multiclass_temporal_audit_v1/temporal_audit.json')
    main(p.parse_args())
