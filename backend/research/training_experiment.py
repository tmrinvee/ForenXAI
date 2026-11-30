"""Reproducible exploratory binary, capture-day-separated model study.

Run `python -m research.training_experiment --help` from backend.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import time
import warnings

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
import xgboost
from xgboost import XGBClassifier
from research.neural_models import NeuralClassifier
import torch

# Split chosen by capture-day file before sampling. The final two files were
# briefly inspected for label counts during setup; this is an exploratory test.
SPLITS = {
    'train': ['Wednesday-14-02-2018', 'Thursday-15-02-2018', 'Friday-16-02-2018',
              'Wednesday-21-02-2018', 'Friday-23-02-2018'],
    'validation': ['Thursday-22-02-2018', 'Wednesday-28-02-2018'],
    'test': ['Thursday-01-03-2018', 'Friday-02-03-2018'],
}
FEATURES = ['Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts', 'TotLen Fwd Pkts',
            'TotLen Bwd Pkts', 'Fwd Pkt Len Max', 'Fwd Pkt Len Mean',
            'Bwd Pkt Len Max', 'Bwd Pkt Len Mean', 'Flow Byts/s', 'Flow Pkts/s',
            'Flow IAT Mean', 'Flow IAT Std', 'Fwd IAT Mean', 'Bwd IAT Mean',
            'Fwd Header Len', 'Bwd Header Len', 'Pkt Len Mean', 'Pkt Len Std',
            'SYN Flag Cnt', 'ACK Flag Cnt', 'RST Flag Cnt', 'Down/Up Ratio']
KNOWN_ATTACKS = {'FTP-BruteForce', 'SSH-Bruteforce', 'DoS attacks-GoldenEye',
 'DoS attacks-Slowloris', 'DoS attacks-Hulk', 'DoS attacks-SlowHTTPTest',
 'DDOS attack-LOIC-UDP', 'DDOS attack-HOIC', 'DDoS attacks-LOIC-HTTP',
 'Brute Force -Web', 'Brute Force -XSS', 'SQL Injection', 'Infilteration', 'Bot'}
SEED = 42


def file_hash(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def sources(root, split):
    for day in SPLITS[split]:
        path = root / (day + '_TrafficForML_CICFlowMeter.csv')
        if not path.is_file():
            raise FileNotFoundError(f'Missing complete capture-day file: {path}')
        yield day, path


def sample_day(path, size, seed):
    """Uniform reservoir sample via random priority, including all CSV rows."""
    rng = np.random.default_rng(seed)
    keep = None
    counts = {}
    total = 0
    for chunk in pd.read_csv(path, usecols=FEATURES + ['Label'], chunksize=50000, low_memory=False):
        chunk['Label'] = chunk['Label'].astype(str).str.strip()
        chunk = chunk[chunk['Label'] != 'Label'].copy()  # repeated header rows
        unknown = set(chunk['Label'].unique()) - KNOWN_ATTACKS - {'Benign'}
        if unknown:
            raise ValueError(f'{path.name}: unknown or missing labels: {sorted(unknown)}')
        for label, count in chunk['Label'].value_counts().items():
            counts[label] = counts.get(label, 0) + int(count)
        total += len(chunk)
        chunk['_random'] = rng.random(len(chunk))
        keep = pd.concat([keep, chunk], ignore_index=True) if keep is not None else chunk
        if len(keep) > size:
            keep = keep.nsmallest(size, '_random')
    if keep is None or keep.empty:
        raise ValueError(f'Empty source: {path}')
    keep = keep.sort_values('_random').drop(columns='_random').reset_index(drop=True)
    for feature in FEATURES:
        keep[feature] = pd.to_numeric(keep[feature], errors='coerce')
    keep[FEATURES] = keep[FEATURES].replace([np.inf, -np.inf], np.nan)
    keep['target'] = (keep['Label'] != 'Benign').astype(int)
    return keep, {'rows_seen': total, 'sampled': len(keep), 'full_label_counts': counts,
                  'sampled_label_counts': {str(k): int(v) for k, v in keep.Label.value_counts().items()}}


def make_model(name, seed=SEED):
    models = {
        'random_forest': RandomForestClassifier(n_estimators=80, min_samples_leaf=3, n_jobs=1, random_state=seed),
        'mlp': NeuralClassifier(kind='mlp', seed=seed),
        'cnn1d': NeuralClassifier(kind='cnn1d', seed=seed),
        'lstm': NeuralClassifier(kind='lstm', seed=seed),
        'xgboost': XGBClassifier(n_estimators=80, max_depth=4, learning_rate=.1, objective='binary:logistic',
                                 eval_metric='logloss', n_jobs=1, random_state=seed),
    }
    if name not in models:
        raise ValueError(f'Unknown model: {name}')
    # Imputer and scaler are fitted only within each training fit.
    return Pipeline([('imputer', SimpleImputer(strategy='median', keep_empty_features=True)),
                     ('scaler', StandardScaler()), ('model', models[name])])


def metrics(y, probabilities, groups, prediction_seconds, threshold=.5):
    y = np.asarray(y); probabilities = np.asarray(probabilities); groups = np.asarray(groups)
    pred = (probabilities >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    by_group = {}
    for group in sorted(set(groups)):
        mask = groups == group
        gy, gp = y[mask], pred[mask]
        recalls = recall_score(gy, gp, labels=[0, 1], average=None, zero_division=0)
        support = [int((gy == label).sum()) for label in [0, 1]]
        by_group[str(group)] = {'rows': int(mask.sum()), 'supports': support,
            'benign_recall': float(recalls[0]) if support[0] else None,
            'attack_recall': float(recalls[1]) if support[1] else None,
            'macro_f1': float(f1_score(gy, gp, labels=[0, 1], average='macro', zero_division=0))}
    present = [v for g in by_group.values() for v in [g['benign_recall'], g['attack_recall']] if v is not None]
    return {'rows': int(len(y)), 'accuracy': float(accuracy_score(y, pred)),
            'macro_f1': float(f1_score(y, pred, labels=[0, 1], average='macro', zero_division=0)),
            'benign_recall': float(tn/(tn+fp)) if tn+fp else None,
            'attack_recall': float(tp/(tp+fn)) if tp+fn else None,
            'false_positive_rate': float(fp/(tn+fp)) if tn+fp else None,
            'worst_capture_class_recall': min(present) if present else None,
            'confusion_matrix': [[int(tn), int(fp)], [int(fn), int(tp)]],
            'prediction_seconds': prediction_seconds, 'per_capture': by_group}


def score(model, frame):
    t = time.perf_counter()
    proba = model.predict_proba(frame[FEATURES])[:, 1]
    return metrics(frame.target, proba, frame.capture, time.perf_counter()-t)


def weights_from_losses(y, groups, probabilities, mode, eta=.5, clip=3.0):
    """Training-only adaptive weights from capture/class binary log loss.

    Capture-class mode normalizes within each class so aggregate class mass is
    balanced; clipping bounds emphasis. Refits use these weights in the selected
    model's weighted learning objective, not only for evaluating predictions.
    """
    y = np.asarray(y); groups = np.asarray(groups)
    if mode == 'original': return np.ones(len(y))
    if mode == 'class': keys = [(int(label),) for label in y]
    elif mode == 'capture': keys = [(str(group),) for group in groups]
    elif mode in ('capture_class', 'static_capture_class'):
        keys = [(str(group), int(label)) for group, label in zip(groups, y)]
    else: raise ValueError(mode)
    p = np.clip(np.asarray(probabilities), 1e-7, 1-1e-7)
    loss = -(y*np.log(p) + (1-y)*np.log(1-p))
    indices = {}
    for i, key in enumerate(keys): indices.setdefault(key, []).append(i)
    means = {key: float(loss[idx].mean()) for key, idx in indices.items()}
    factors = {key: 1.0 if mode == 'static_capture_class' else np.exp(np.clip(eta * means[key], -10, 10)) for key in indices}
    weight = np.zeros(len(y))
    for key, idx in indices.items(): weight[idx] = factors[key]/len(idx)
    # Bound concentration at the group level, before class balancing.
    if mode != 'static_capture_class':
        median_factor = np.median(list(factors.values()))
        for key, idx in indices.items():
            weight[idx] *= min(factors[key], clip*median_factor)/factors[key]
    if mode in ('class', 'capture_class', 'static_capture_class'):
        for label in np.unique(y):
            mask = y == label
            weight[mask] /= weight[mask].sum()
    return weight / weight.mean()


def train_variant(name, train, mode):
    x, y = train[FEATURES], train.target.to_numpy()
    if len(np.unique(y)) != 2: raise ValueError('Training sample must contain both binary classes')
    start = time.perf_counter()
    model = make_model(name)
    model.fit(x, y)
    if mode != 'original':
        for _ in range(2):
            p = model.predict_proba(x)[:, 1]
            w = weights_from_losses(y, train.capture, p, mode)
            model = make_model(name)
            model.fit(x, y, model__sample_weight=w)
    return model, time.perf_counter()-start


def load_prepared(out, split):
    return pd.read_pickle(out / (split + '.pkl'))


def prepare(args):
    root, out = Path(args.data), Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    if any((out / name).exists() for name in ('data_manifest.json', 'comparison.json', 'frozen_hashes.json', 'exploratory_test_results.json')):
        raise FileExistsError('Experiment directory already contains a run; choose a new --output directory')
    manifest = {'split': SPLITS, 'seed': SEED, 'rows_per_capture': args.rows_per_capture,
                'features': FEATURES, 'binary_label': 'Benign vs known attack labels', 'sources': {},
                'versions': {'python': platform.python_version(), 'numpy': np.__version__,
                             'pandas': pd.__version__, 'sklearn': sklearn.__version__, 'xgboost': xgboost.__version__, 'torch': torch.__version__},
                'test_note': 'Exploratory only: first 20,000 labels in each source were inspected during setup.'}
    for split in SPLITS:
        frames = []
        for index, (day, path) in enumerate(sources(root, split)):
            print(f'Preparing {split}: {day}', flush=True)
            frame, info = sample_day(path, args.rows_per_capture, SEED+index)
            frame['capture'] = day
            frames.append(frame)
            info.update({'filename': str(path.resolve()), 'sha256': file_hash(path)})
            manifest['sources'][day] = info
        combined = pd.concat(frames, ignore_index=True)
        combined.to_pickle(out/(split+'.pkl'))
    (out/'data_manifest.json').write_text(json.dumps(manifest, indent=2))


def compare(args):
    out = Path(args.output)
    if any((out / name).exists() for name in ('comparison.json', 'frozen_hashes.json', 'exploratory_test_results.json')):
        raise FileExistsError('Comparison already frozen; prepare a new experiment directory')
    train, val = load_prepared(out, 'train'), load_prepared(out, 'validation')
    records = {}
    for name in ['random_forest', 'xgboost', 'mlp', 'cnn1d', 'lstm']:
        print('Baseline:', name, flush=True)
        model, seconds = train_variant(name, train, 'original')
        records[name] = {'training_seconds': seconds, 'validation': score(model, val)}
    # Select using validation macro-F1; deterministic tie-break by name.
    winner = sorted(records, key=lambda n: (-records[n]['validation']['macro_f1'], n))[0]
    models = {}
    variants = {}
    for mode in ['original', 'static_capture_class', 'class', 'capture', 'capture_class']:
        print('Variant:', winner, mode, flush=True)
        model, seconds = train_variant(winner, train, mode)
        models[mode] = model
        variants[mode] = {'training_seconds': seconds, 'validation': score(model, val)}
    # Fixed in advance: compare proposed full variant against baseline; no tuning on test.
    for mode, model in models.items(): joblib.dump(model, out/(mode+'.joblib'))
    config = {'winner': winner, 'selection_rule': 'highest pooled validation macro-F1; name breaks ties',
              'baseline_models': records, 'variants': variants,
              'candidate': 'capture_class', 'threshold': .5,
              'prepared_data_sha256': {split: file_hash(out/(split+'.pkl')) for split in SPLITS},
              'test_status': 'not evaluated; run test only after freezing artifacts',
              'limitations': 'Exploratory CSE-CIC-IDS2018 binary capture-day split; no independent external dataset. Test source labels were previewed during setup.'}
    (out/'comparison.json').write_text(json.dumps(config, indent=2, allow_nan=False))
    hashes = {mode: file_hash(out/(mode+'.joblib')) for mode in models}
    (out/'frozen_hashes.json').write_text(json.dumps(hashes, indent=2))
    print('Selected:', winner, flush=True)


def test(args):
    out=Path(args.output)
    if (out/'exploratory_test_results.json').exists():
        raise FileExistsError('Test results already exist; use a fresh experiment directory')
    hashes=json.loads((out/'frozen_hashes.json').read_text())
    if any(file_hash(out/(mode+'.joblib')) != digest for mode, digest in hashes.items()):
        raise ValueError('Frozen model hash mismatch; rerun comparison and freeze before test')
    comparison = json.loads((out/'comparison.json').read_text())
    expected = comparison.get('prepared_data_sha256', {}).get('test')
    if expected and file_hash(out/'test.pkl') != expected:
        raise ValueError('Prepared test data hash mismatch')
    frame=load_prepared(out, 'test')
    result={}
    for mode in hashes:
        model=joblib.load(out/(mode+'.joblib'))
        result[mode]=score(model, frame)
    path=out/'exploratory_test_results.json'
    if path.exists(): raise FileExistsError('Test results already exist; use a fresh experiment directory')
    path.write_text(json.dumps(result, indent=2, allow_nan=False))
    print('Wrote exploratory test results:',path,flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('stage', choices=['prepare','compare','test'])
    p.add_argument('--data', default='../datasets/CSE-CIC-IDS2018')
    p.add_argument('--output', default='research/runs/cse_exploratory')
    p.add_argument('--rows-per-capture', type=int, default=3000)
    a=p.parse_args()
    if a.rows_per_capture <= 0: p.error('--rows-per-capture must be positive')
    {'prepare': prepare, 'compare': compare, 'test': test}[a.stage](a)

if __name__ == '__main__': main()
