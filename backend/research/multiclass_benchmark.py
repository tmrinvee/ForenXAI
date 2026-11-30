"""Exploratory multiclass comparison with a separate, frozen test stage.

Run from backend:
    python -m research.multiclass_benchmark train --data-dir DATA --output RUN
    python -m research.multiclass_benchmark evaluate --data-dir DATA --output RUN

Data frames must contain the manifest's feature_order and a string Label.
A single test evaluation is allowed per run. This cannot make previously viewed
or row-split data independent; describe the data provenance alongside results.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.preprocessing import StandardScaler
import torch
from torch import nn
import xgboost
from xgboost import XGBClassifier

SEED = 42
BASELINES = ('random_forest', 'xgboost', 'mlp', 'cnn1d', 'lstm')
VARIANTS = ('sqrt_balanced', 'balanced', 'tuned')
DEFAULT_MANIFEST = Path(__file__).resolve().parents[2] / 'research/historical_16_class_manifest.json'


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def dump_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, allow_nan=False) + '\n')


def load_manifest(path):
    manifest = json.loads(Path(path).read_text())
    features, classes = manifest['feature_order'], manifest['classes']
    if not features or len(features) != len(set(features)):
        raise ValueError('Manifest feature_order must be nonempty and unique')
    if len(classes) < 2 or len(classes) != len(set(classes)):
        raise ValueError('Manifest classes must contain unique labels')
    if any(not isinstance(label, str) for label in classes):
        raise ValueError('Manifest classes must be strings')
    return features, classes


def read_frame(path, features, classes, require_all=False):
    df = pd.read_pickle(path)
    if not isinstance(df, pd.DataFrame):
        raise ValueError(f'{path}: expected pandas DataFrame')
    missing = set(features + ['Label']) - set(df.columns)
    if missing:
        raise ValueError(f'{path}: missing columns {sorted(missing)}')
    if not len(df) or df['Label'].isna().any():
        raise ValueError(f'{path}: empty input or missing Label')
    y_names = df['Label'].astype(str).str.strip()
    unknown = set(y_names) - set(classes)
    if unknown:
        raise ValueError(f'{path}: labels absent from manifest: {sorted(unknown)}')
    absent = set(classes) - set(y_names)
    if require_all and absent:
        raise ValueError(f'{path}: training data missing classes: {sorted(absent)}')
    x = df[features].apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan)
    return x, np.asarray([classes.index(v) for v in y_names], dtype=np.int64)


class Network(nn.Module):
    def __init__(self, kind, n_features, n_classes):
        super().__init__()
        self.kind = kind
        if kind == 'mlp':
            self.net = nn.Sequential(nn.Linear(n_features, 64), nn.ReLU(), nn.Linear(64, n_classes))
        elif kind == 'cnn1d':
            self.conv = nn.Sequential(nn.Conv1d(1, 16, 3, padding=1), nn.ReLU(), nn.AdaptiveAvgPool1d(1))
            self.output = nn.Linear(16, n_classes)
        elif kind == 'lstm':
            self.recurrent = nn.LSTM(input_size=1, hidden_size=16, batch_first=True)
            self.output = nn.Linear(16, n_classes)
        else:
            raise ValueError(kind)

    def forward(self, x):
        if self.kind == 'mlp':
            return self.net(x)
        if self.kind == 'cnn1d':
            return self.output(self.conv(x.unsqueeze(1)).squeeze(-1))
        y, _ = self.recurrent(x.unsqueeze(-1))
        return self.output(y[:, -1])


def training_weights(y, mode, n_classes):
    if mode in ('original', 'tuned'):
        return np.ones(len(y), dtype=np.float32)
    counts = np.bincount(y, minlength=n_classes)
    if np.any(counts == 0):
        raise ValueError('Every class must have training examples')
    exponent = {'sqrt_balanced': .5, 'balanced': 1.0}[mode]
    weights = (len(y) / (n_classes * counts[y])) ** exponent
    return (weights / weights.mean()).astype(np.float32)


def fit_model(name, x, y, mode, config, n_classes):
    weights = training_weights(y, mode, n_classes)
    t = time.perf_counter()
    if name == 'random_forest':
        model = RandomForestClassifier(n_estimators=config['trees'] * (2 if mode == 'tuned' else 1),
                                       min_samples_leaf=1 if mode == 'tuned' else 3,
                                       n_jobs=1, random_state=config['seed'])
        model.fit(x, y, sample_weight=weights)
    elif name == 'xgboost':
        model = XGBClassifier(n_estimators=config['trees'] * (2 if mode == 'tuned' else 1),
                              max_depth=6 if mode == 'tuned' else 4,
                              learning_rate=.05 if mode == 'tuned' else .1,
                              objective='multi:softprob', num_class=n_classes,
                              eval_metric='mlogloss', tree_method='hist', n_jobs=1,
                              random_state=config['seed'])
        model.fit(x, y, sample_weight=weights)
    else:
        torch.set_num_threads(1)
        torch.manual_seed(config['seed'])
        net = Network(name, x.shape[1], n_classes)
        opt = torch.optim.Adam(net.parameters(), lr=.001)
        criterion = nn.CrossEntropyLoss(reduction='none')
        tx, ty = torch.from_numpy(x), torch.from_numpy(y)
        tw = torch.from_numpy(weights)
        generator = torch.Generator().manual_seed(config['seed'])
        net.train()
        for _ in range(config['epochs'] * (2 if mode == 'tuned' else 1)):
            for idx in torch.randperm(len(x), generator=generator).split(config['batch_size']):
                opt.zero_grad()
                loss = (criterion(net(tx[idx]), ty[idx]) * tw[idx]).mean()
                loss.backward()
                opt.step()
        net.eval()
        model = net
    return model, time.perf_counter() - t


def predict(name, model, x, batch_size):
    if name in ('random_forest', 'xgboost'):
        return np.asarray(model.predict(x), dtype=np.int64)
    torch.set_num_threads(1)
    model.eval()
    predictions = []
    with torch.no_grad():
        for start in range(0, len(x), batch_size):
            logits = model(torch.from_numpy(x[start:start + batch_size]))
            predictions.append(logits.argmax(dim=1).cpu().numpy())
    return np.concatenate(predictions).astype(np.int64)


def metrics(y, pred, classes):
    labels = np.arange(len(classes))
    cm = confusion_matrix(y, pred, labels=labels)
    p, r, f, supports = precision_recall_fscore_support(y, pred, labels=labels, zero_division=0)
    result = {'rows': len(y), 'accuracy': float(accuracy_score(y, pred)),
              'macro_f1_all_manifest_classes': float(f1_score(y, pred, labels=labels, average='macro', zero_division=0)),
              # sklearn's default macro average uses the union of true and
              # predicted classes.  Restrict this diagnostic to classes with
              # ground-truth support, so an unsupported predicted class is
              # not silently counted as an additional observed class.  False
              # predictions still affect precision/recall for supported classes.
              'macro_f1_observed_classes': float(f1_score(y, pred, labels=np.unique(y), average='macro', zero_division=0)),
              'macro_f1_true_or_predicted_classes': float(f1_score(y, pred, average='macro', zero_division=0)),
              'weighted_f1': float(f1_score(y, pred, average='weighted', zero_division=0)),
              'confusion_matrix': cm.tolist(),
              'per_class': {name: {'support': int(supports[i]), 'precision': float(p[i]),
                                   'recall': float(r[i]) if supports[i] else None,
                                   'f1': float(f[i]) if supports[i] else None}
                            for i, name in enumerate(classes)}}
    benign = next((i for i, name in enumerate(classes) if name.lower() == 'benign'), None)
    if benign is not None:
        mask = y == benign
        count = int(mask.sum())
        fp = int(np.sum(pred[mask] != benign))
        result['benign_as_attack_false_positive_rate'] = fp / count if count else None
        result['benign_support'] = count
        result['benign_predicted_as_attack'] = fp
    return result


def save_model(path, name, model):
    if name in ('random_forest', 'xgboost'):
        joblib.dump(model, path)
    else:
        torch.save(model.state_dict(), path)


def load_model(path, name, n_features, n_classes):
    if name in ('random_forest', 'xgboost'):
        return joblib.load(path)
    model = Network(name, n_features, n_classes)
    model.load_state_dict(torch.load(path, map_location='cpu', weights_only=True))
    return model


def train(args):
    data_dir, out, manifest_path = Path(args.data_dir), Path(args.output), Path(args.manifest)
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output directory must be new or empty; existing evidence is never overwritten')
    out.mkdir(parents=True, exist_ok=True)
    features, classes = load_manifest(manifest_path)
    data_manifest_path = data_dir / 'manifest.json'
    data_manifest = json.loads(data_manifest_path.read_text()) if data_manifest_path.exists() else {}
    expected_test_hash = data_manifest.get('partition_file_sha256', {}).get('test')
    paths = {s: data_dir / f'{s}.pkl' for s in ('train', 'validation')}
    hashes = {s: sha256(path) for s, path in paths.items()}
    x_train, y_train = read_frame(paths['train'], features, classes, require_all=True)
    x_val, y_val = read_frame(paths['validation'], features, classes)
    imputer = SimpleImputer(strategy='median', keep_empty_features=True)
    scaler = StandardScaler()
    tr = np.asarray(scaler.fit_transform(imputer.fit_transform(x_train)), dtype=np.float32)
    va = np.asarray(scaler.transform(imputer.transform(x_val)), dtype=np.float32)
    joblib.dump({'imputer': imputer, 'scaler': scaler}, out / 'preprocessor.joblib')
    config = {'seed': args.seed, 'trees': args.trees, 'epochs': args.epochs,
              'batch_size': args.batch_size, 'features': features, 'classes': classes}
    records = {}
    def fit_and_record(name, mode):
        key = name + '__' + mode
        print(f'Training {key}', flush=True)
        model, seconds = fit_model(name, tr, y_train, mode, config, len(classes))
        extension = '.joblib' if name in ('random_forest', 'xgboost') else '.pt'
        filename = key + extension
        save_model(out / filename, name, model)
        scores = metrics(y_val, predict(name, model, va, args.batch_size), classes)
        records[key] = {'family': name, 'weighting': mode, 'file': filename,
                        'sha256': sha256(out / filename), 'training_seconds': seconds,
                        'validation': scores}
    for name in BASELINES:
        fit_and_record(name, 'original')
    rank = sorted(BASELINES, key=lambda n: (-records[n + '__original']['validation']['macro_f1_all_manifest_classes'], n))
    for name in rank[:2]:
        for variant in VARIANTS:
            fit_and_record(name, variant)
    selected = sorted(records, key=lambda n: (-records[n]['validation']['macro_f1_all_manifest_classes'], n))[0]
    freeze = {'protocol_version': 1,
              'scope': 'Exploratory; any claimed independent generalization depends on the dataset provenance and split.',
              'selection_protocol': 'Rank five original baselines by validation macro-F1 over manifest classes, alphabetical tie-break. Train square-root inverse-frequency, inverse-frequency, and a prespecified family-specific tuned version of the first two. For forests use twice as many trees and leaf size 1; for XGBoost use twice as many trees, max depth 6 and learning rate 0.05; for neural networks use twice as many epochs. Select highest validation macro-F1 across all candidates, alphabetical tie-break. Freeze before test. Baselines have smaller compute budgets than the tuned variants, so this is not a budget-matched comparison.',
              'models': records, 'baseline_ranking': rank, 'selected': selected, 'configuration': config,
              'source': {'manifest_path': str(manifest_path.resolve()), 'manifest_sha256': sha256(manifest_path),
                         'train_path': str(paths['train'].resolve()), 'train_sha256': hashes['train'],
                         'validation_path': str(paths['validation'].resolve()), 'validation_sha256': hashes['validation'],
                         'data_manifest_sha256': sha256(data_manifest_path) if data_manifest_path.exists() else None,
                         'expected_test_sha256': expected_test_hash,
                         'script_sha256': sha256(__file__)},
              'preprocessor_sha256': sha256(out / 'preprocessor.joblib'),
              'versions': {'python': platform.python_version(), 'numpy': np.__version__, 'pandas': pd.__version__,
                           'scikit_learn': sklearn.__version__, 'xgboost': xgboost.__version__, 'torch': torch.__version__}}
    dump_json(out / 'frozen.json', freeze)
    print(f'Frozen selection: {selected}; validation macro-F1: {records[selected]["validation"]["macro_f1_all_manifest_classes"]:.6f}', flush=True)


def evaluate(args):
    out, data_dir = Path(args.output), Path(args.data_dir)
    frozen_path = out / 'frozen.json'
    frozen = json.loads(frozen_path.read_text())
    if frozen['source']['script_sha256'] != sha256(__file__):
        raise ValueError('Benchmark script changed after freeze; restore the original script for evaluation')
    if sha256(out / 'preprocessor.joblib') != frozen['preprocessor_sha256']:
        raise ValueError('Preprocessor hash does not match freeze')
    for record in frozen['models'].values():
        if sha256(out / record['file']) != record['sha256']:
            raise ValueError(f'Model hash does not match freeze: {record["file"]}')
    lock = out / 'test_evaluation_started.lock'
    if (out / 'test_results.json').exists():
        raise FileExistsError('This run already has test results; test evaluation is not repeatable for model selection')
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise FileExistsError('Test evaluation already started for this frozen run; inspect the existing lock/results') from exc
    with os.fdopen(fd, 'w') as f:
        f.write('Test evaluation was started. Preserve this record.\n')
    test_path = data_dir / 'test.pkl'
    test_sha = sha256(test_path)
    if frozen['source'].get('expected_test_sha256') and test_sha != frozen['source']['expected_test_sha256']:
        raise ValueError('Test file changed since the data preparation manifest')
    if test_sha in (frozen['source']['train_sha256'], frozen['source']['validation_sha256']):
        raise ValueError('Test file is identical to training or validation file')
    config = frozen['configuration']
    x, y = read_frame(test_path, config['features'], config['classes'])
    pre = joblib.load(out / 'preprocessor.joblib')
    x = np.asarray(pre['scaler'].transform(pre['imputer'].transform(x)), dtype=np.float32)
    results = {}
    for key, record in frozen['models'].items():
        print(f'Evaluating frozen {key}', flush=True)
        model = load_model(out / record['file'], record['family'], len(config['features']), len(config['classes']))
        results[key] = metrics(y, predict(record['family'], model, x, config['batch_size']), config['classes'])
    report = {'scope': frozen['scope'], 'selected': frozen['selected'], 'frozen_sha256': sha256(frozen_path),
              'test_path': str(test_path.resolve()), 'test_sha256': test_sha, 'models': results,
              'note': 'All test outcomes are disclosed. The test is independent only if its dataset provenance and split support that claim.'}
    dump_json(out / 'test_results.json', report)
    print(f'Test results saved to {out / "test_results.json"}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=['train', 'evaluate'])
    parser.add_argument('--data-dir', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--manifest', default=str(DEFAULT_MANIFEST))
    parser.add_argument('--seed', type=int, default=SEED)
    parser.add_argument('--trees', type=int, default=80)
    parser.add_argument('--epochs', type=int, default=8)
    parser.add_argument('--batch-size', type=int, default=512)
    args = parser.parse_args()
    if min(args.trees, args.epochs, args.batch_size) <= 0:
        parser.error('trees, epochs, and batch-size must be positive')
    if args.stage == 'train':
        train(args)
    else:
        evaluate(args)


if __name__ == '__main__':
    main()
