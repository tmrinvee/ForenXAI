"""Exercise train-only imputation on packet fixtures, not a training dataset.

This is a diagnostic of selected fields. It does not make the patched extractor
safe, validate packet labels, or train a model. Indicators shown in the report
are proposals and are not inputs to the existing research runner or desktop.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

from research.nine_class_experiment import prepare

FIELDS = ('Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std',
          'Flow IAT Max', 'Flow IAT Min')
CONTEXT = ('Flow Duration', 'Total Fwd Packet', 'Total Bwd packets')


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def load(path):
    with Path(path).open(newline='') as stream:
        header = [name.strip() for name in next(csv.reader(stream))]
    if len(header) != len(set(header)):
        raise ValueError('duplicate CSV column names')
    frame = pd.read_csv(path, skipinitialspace=True)
    frame.columns = frame.columns.str.strip()
    if not frame.columns.is_unique:
        raise ValueError('duplicate CSV column names')
    required = set(FIELDS + CONTEXT)
    if frame.empty or required - set(frame.columns):
        raise ValueError(f'empty CSV or missing fields: {sorted(required - set(frame.columns))}')
    columns = list(FIELDS + CONTEXT)
    # pd.to_numeric fails closed on strings other than CSV missing values.
    frame = frame[columns].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
    context = frame[list(CONTEXT)].to_numpy(float)
    if (not np.isfinite(context).all() or (context < 0).any() or
            (context[:, 1:] != np.floor(context[:, 1:])).any() or
            ((context[:, 1] + context[:, 2]) < 1).any()):
        raise ValueError('invalid duration or packet count')
    return frame


def diagnose(train_path, heldout_path):
    if sha(train_path) == sha(heldout_path):
        raise ValueError('training and held-out fixture bytes must differ')
    train, held = load(train_path), load(heldout_path)
    _, val, imputer, scaler = prepare(train[list(FIELDS)], held[list(FIELDS)])
    data = held[list(FIELDS)]
    count = held['Total Fwd Packet'] + held['Total Bwd packets']
    zero_duration = held['Flow Duration'].eq(0)
    one_packet = count.eq(1)
    # These indicators record observable conditions; their causal interpretation
    # and utility must be studied with independently labeled representative data.
    rows = []
    for i in range(len(held)):
        missing = data.iloc[i].isna()
        rows.append({
            'duration_zero': bool(zero_duration.iloc[i]),
            'one_packet': bool(one_packet.iloc[i]),
            'missing_fields': [name for name in FIELDS if missing[name]],
            'scaled_fields': {name: float(val[i, j]) for j, name in enumerate(FIELDS)},
        })
    return {
        'purpose': 'Synthetic packet fixtures only; no trained model or extractor validation',
        'training_fixture_sha256': sha(train_path), 'heldout_fixture_sha256': sha(heldout_path),
        'training_rows': len(train), 'heldout_rows': len(held),
        'training_missing_count': {f: int(train[f].isna().sum()) for f in FIELDS},
        'heldout_missing_count': {f: int(held[f].isna().sum()) for f in FIELDS},
        'training_medians': dict(zip(FIELDS, [float(x) for x in imputer.statistics_])),
        'training_imputed_means': dict(zip(FIELDS, [float(x) for x in scaler.mean_])),
        'training_scales': dict(zip(FIELDS, [float(x) for x in scaler.scale_])),
        'heldout_rows_detail': rows,
        'proposed_indicators_only': ['duration_zero', 'one_packet', 'missing_fields'],
        'limitations': ['Indicators are not used by the current runner or application.',
                        'The two training rows are synthetic and cannot establish imputation quality.',
                        'Do not use this diagnostic to approve the extractor or a model.'],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--train-fixture', type=Path, required=True)
    p.add_argument('--heldout-fixture', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    result = diagnose(args.train_fixture, args.heldout_fixture)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write('\n')


if __name__ == '__main__':
    main()
