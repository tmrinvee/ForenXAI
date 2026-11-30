"""Nine-class, capture-separated study: frozen validation selection, then held-out tests.

Inputs must be independently verified CSVs and a precommitted JSON manifest.  The
script checks the declared contract and group overlap, not truth of annotations,
CICFlowMeter equivalence, duplicate flows, or experimental independence. Training
never opens test/external files. Evaluate only after the selection is frozen.
Never treat test results as a tuning set or a failed result as evidence of success.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
import torch
import xgboost
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler

from research.multiclass_benchmark import BASELINES, Network, fit_model, metrics, predict

CLASSES = ('Benign', 'DoS', 'DDoS', 'Reconnaissance', 'Brute Force', 'Exploit', 'Web Attack', 'MITM', 'Exfiltration')
TRAINING_DATASETS = frozenset(('TII-SSRC-23', 'UWF-ZeekData24', 'TON_IoT', 'NetsLab-5GORAN-IDD-v2'))
EXTERNAL_DATASETS = frozenset(('Unraveled', 'HIKARI-2021'))
SPLITS = ('train', 'validation', 'test', 'external')
GROUPS = ('CaptureID', 'CaptureSHA256', 'SessionID')
HEX = re.compile(r'^[a-f0-9]{64}$')
CODE_PATHS = {'script_sha256': Path(__file__),
              'model_implementation_sha256': Path(__file__).with_name('multiclass_benchmark.py')}


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, allow_nan=False) + '\n')


def read_manifest(path):
    path = Path(path).resolve()
    data = json.loads(path.read_text())
    features = data.get('feature_order')
    reserved = {'Label', 'Dataset', *GROUPS}
    if (not isinstance(features, list) or not features or
        any(not isinstance(x, str) or not x or x in reserved for x in features) or len(set(features)) != len(features)):
        raise ValueError('feature_order must contain unique nonempty feature names, excluding metadata')
    extractor = data.get('extractor', {})
    if not isinstance(extractor.get('version'), str) or not extractor['version'].strip():
        raise ValueError('extractor.version is required')
    for key in ('executable_sha256', 'configuration_sha256'):
        if not HEX.fullmatch(extractor.get(key, '')):
            raise ValueError(f'extractor.{key} must be a SHA-256 digest')
    if not isinstance(data.get('label_provenance'), str) or not data['label_provenance'].strip():
        raise ValueError('label_provenance must describe independently verified associations')
    if set(data.get('splits', {})) != set(SPLITS):
        raise ValueError(f'manifest must declare exactly {SPLITS}')
    for split, entry in data['splits'].items():
        if not isinstance(entry, dict) or not isinstance(entry.get('path'), str) or not entry['path']:
            raise ValueError(f'{split}: missing path')
        if not HEX.fullmatch(entry.get('sha256', '')):
            raise ValueError(f'{split}: missing precommitted sha256')
        allowed = EXTERNAL_DATASETS if split == 'external' else TRAINING_DATASETS
        ds = entry.get('datasets')
        if not isinstance(ds, list) or not ds or len(set(ds)) != len(ds) or not set(ds) <= allowed:
            raise ValueError(f'{split}: datasets must be a nonempty list from {sorted(allowed)}')
    if len({data['splits'][s]['sha256'] for s in SPLITS}) != len(SPLITS):
        raise ValueError('partition file hashes must differ')
    return path, data


def load_split(manifest_path, manifest, split, require_all=False, *, classes=CLASSES):
    spec = manifest['splits'][split]
    path = Path(spec['path'])
    if not path.is_absolute():
        path = manifest_path.parent / path
    if digest(path) != spec['sha256']:
        raise ValueError(f'{split}: file SHA-256 differs from precommitted manifest')
    df = pd.read_csv(path, dtype={column: 'string' for column in ('Label', 'Dataset', *GROUPS)})
    if digest(path) != spec['sha256']:
        raise ValueError(f'{split}: file changed while being read')
    features = manifest['feature_order']
    missing = set(features + ['Label', 'Dataset', *GROUPS]) - set(df.columns)
    if missing or not len(df):
        raise ValueError(f'{split}: missing columns {sorted(missing)} or empty file')
    for col in ('Label', 'Dataset', *GROUPS):
        if df[col].isna().any() or df[col].str.strip().eq('').any():
            raise ValueError(f'{split}: {col} contains missing/empty values')
        df[col] = df[col].str.strip()
    if not set(df.Dataset).issubset(spec['datasets']):
        raise ValueError(f'{split}: undeclared dataset(s)')
    if not df.CaptureSHA256.str.fullmatch(HEX).all():
        raise ValueError(f'{split}: CaptureSHA256 must be lowercase sha256')
    if set(df.Label) - set(classes):
        raise ValueError(f'{split}: unknown labels {sorted(set(df.Label) - set(classes))}')
    if require_all and set(df.Label) != set(classes):
        raise ValueError(f'{split}: all {len(classes)} classes required; missing {sorted(set(classes) - set(df.Label))}')
    mapping = df[['CaptureSHA256', 'CaptureID', 'Dataset']].drop_duplicates()
    if mapping['CaptureSHA256'].duplicated().any() or mapping['CaptureID'].duplicated().any():
        raise ValueError(f'{split}: inconsistent capture ID, SHA-256 or dataset mapping')
    # Numeric parsing fails closed on malformed strings; explicit NaNs are imputed using train only.
    x = df[features].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
    y = df.Label.map({name: idx for idx, name in enumerate(classes)}).to_numpy(dtype=np.int64)
    return df, x, y


def assert_disjoint(parts):
    names = list(parts)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            for col in GROUPS:
                overlap = set(parts[a][col]) & set(parts[b][col])
                if overlap:
                    raise ValueError(f'{col} overlaps {a} and {b}: {sorted(overlap)[:3]}')


def with_capture_metrics(y, pred, df, *, classes=CLASSES):
    result = metrics(y, pred, classes)
    result['per_capture'] = {}
    capture = df.CaptureSHA256.to_numpy()
    for identifier in sorted(set(capture)):
        mask = capture == identifier
        entry = metrics(y[mask], pred[mask], classes)
        entry['capture_id'] = str(df.loc[mask, 'CaptureID'].iloc[0])
        entry['dataset'] = str(df.loc[mask, 'Dataset'].iloc[0])
        result['per_capture'][identifier] = entry
    result['per_dataset'] = {}
    for dataset in sorted(set(df.Dataset)):
        mask = df.Dataset.to_numpy() == dataset
        result['per_dataset'][str(dataset)] = metrics(y[mask], pred[mask], classes)
    return result


def prepare(train_x, val_x):
    # A column absent for every training flow cannot be estimated by median
    # imputation. Silently replacing it with zero can conceal an extractor or
    # schema mismatch, so require investigation before fitting any candidates.
    missing = train_x.columns[train_x.isna().all()].tolist()
    if missing:
        raise ValueError(f'train: feature(s) contain no finite observations: {missing}')
    imputer = SimpleImputer(strategy='median', keep_empty_features=True)
    scaler = StandardScaler()
    tr = np.asarray(scaler.fit_transform(imputer.fit_transform(train_x)), dtype=np.float32)
    val = np.asarray(scaler.transform(imputer.transform(val_x)), dtype=np.float32)
    return tr, val, imputer, scaler


def version_info():
    return {'python': platform.python_version(), 'numpy': np.__version__, 'pandas': pd.__version__,
            'scikit_learn': sklearn.__version__, 'xgboost': xgboost.__version__, 'torch': torch.__version__}


def develop_top_models(rank, records, fit_and_score):
    """Use validation only; fit second-place variants only if the first fails.

    A tie is not an improvement. Even if the second family improves on its
    own baseline, it must beat the first baseline to become the selection.
    """
    def score(key):
        return records[key]['validation']['macro_f1_all_manifest_classes']

    def variants(name):
        for mode in ('sqrt_balanced', 'balanced'):
            fit_and_score(name, mode)
        return [f'{name}__sqrt_balanced', f'{name}__balanced']

    first, second = rank[:2]
    first_original = f'{first}__original'
    first_variants = variants(first)
    first_improved = max(score(k) for k in first_variants) > score(first_original)
    if not first_improved:
        variants(second)
    # Strict improvements only: preserve the baseline on ties. Deterministic
    # alphabetical tie break between equally scoring improved variants.
    improved = [k for k in records if score(k) > score(first_original)]
    selected = min(improved, key=lambda k: (-score(k), k)) if improved else first_original
    return selected, {
        'first_baseline': first_original,
        'second_baseline': f'{second}__original',
        'first_modification_improved': first_improved,
        'second_modifications_attempted': not first_improved,
        'selected_beats_first_baseline_on_validation': score(selected) > score(first_original),
    }


def train(args, *, classes=CLASSES, code_paths=None, manifest_check=None):
    code_paths = CODE_PATHS if code_paths is None else code_paths
    initial_code_hashes = {name: digest(path) for name, path in code_paths.items()}
    manifest_hash = digest(args.manifest)
    manifest_path, manifest = read_manifest(args.manifest)
    if manifest_check is not None:
        manifest_check(manifest)
    if digest(manifest_path) != manifest_hash:
        raise RuntimeError('manifest changed while being read; no selection was frozen')
    out = Path(args.output)
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('output must be a new or empty directory')
    out.mkdir(parents=True, exist_ok=True)
    train_df, train_x, train_y = load_split(manifest_path, manifest, 'train', True, classes=classes)
    val_df, val_x, val_y = load_split(manifest_path, manifest, 'validation', True, classes=classes)
    assert_disjoint({'train': train_df, 'validation': val_df})
    tr, va, imputer, scaler = prepare(train_x, val_x)
    np.savez(out / 'preprocessing.npz', median=imputer.statistics_, mean=scaler.mean_, scale=scaler.scale_)
    config = {'seed': args.seed, 'trees': args.trees, 'epochs': args.epochs, 'batch_size': args.batch_size,
              'features': manifest['feature_order'], 'classes': list(classes)}
    records = {}
    def fit_and_score(name, mode):
        print(f'Training {name} ({mode})', flush=True)
        model, seconds = fit_model(name, tr, train_y, mode, config, len(classes))
        pred = predict(name, model, va, config['batch_size'])
        suffix = '.joblib' if name == 'random_forest' else ('.json' if name == 'xgboost' else '.pt')
        filename = f'{name}__{mode}{suffix}'
        if name == 'random_forest':
            joblib.dump(model, out / filename)
        elif name == 'xgboost':
            model.save_model(out / filename)
        else:
            torch.save(model.state_dict(), out / filename)
        records[f'{name}__{mode}'] = {'family': name, 'weighting': mode, 'training_seconds': seconds,
                                     'file': filename, 'sha256': digest(out / filename),
                                     'validation': with_capture_metrics(val_y, pred, val_df, classes=classes)}
    for name in BASELINES:
        fit_and_score(name, 'original')
    rank = sorted(BASELINES, key=lambda n: (-records[n + '__original']['validation']['macro_f1_all_manifest_classes'], n))
    selected, development = develop_top_models(rank, records, fit_and_score)
    if any(digest(path) != initial_code_hashes[name] for name, path in code_paths.items()):
        raise RuntimeError('training code changed during fitting; no selection was frozen')
    if digest(manifest_path) != manifest_hash:
        raise RuntimeError('manifest changed during fitting; no selection was frozen')
    for split in ('train', 'validation'):
        spec = manifest['splits'][split]
        source = Path(spec['path'])
        if not source.is_absolute():
            source = manifest_path.parent / source
        if digest(source) != spec['sha256']:
            raise RuntimeError(f'{split} file changed during fitting; no selection was frozen')
    frozen = {'protocol_version': 2, 'baseline_ranking': rank, 'models': records, 'selected': selected,
              'development_decision': development,
              'configuration': config, 'versions': version_info(), 'manifest_sha256': manifest_hash,
              'preprocessor_sha256': digest(out / 'preprocessing.npz'),
              'observed_datasets': {'train': sorted(set(train_df.Dataset)), 'validation': sorted(set(val_df.Dataset))},
              **initial_code_hashes,
              'selection_protocol': f'Rank five original baselines by validation macro-F1 across all {len(classes)} classes, ties by name. Fit square-root and full inverse-class-frequency variants for the first baseline. Only if neither strictly improves on it, fit both variants for the second baseline. Select the best candidate only when it strictly beats the first baseline; otherwise retain that baseline. Ties between improved variants break by candidate name. No holdout guides selection. Unequal search opportunities preclude an unqualified family superiority claim.',
              'limitations': ['Dataset identity, label verification, session group quality, extractor parity and absence of duplicate flows depend on independent audit.', 'CNN and LSTM traverse the feature vector and do not model packet time series.', 'Source shift and small groups limit inference; no hypothesis about improvement is assumed.', 'Fitted artifacts are research artifacts; deployment and SHAP require separate verification.', 'Random Forest uses joblib/pickle: never load an untrusted run, even if hashes appear valid.']}
    write_json(out / 'frozen.json', frozen)
    print(f'Selected {selected} by validation macro-F1; selection frozen.', flush=True)


def evaluate(args, *, classes=CLASSES, code_paths=None, manifest_check=None, require_test_class_coverage=False):
    code_paths = CODE_PATHS if code_paths is None else code_paths
    manifest_hash = digest(args.manifest)
    manifest_path, manifest = read_manifest(args.manifest)
    if manifest_check is not None:
        manifest_check(manifest)
    if digest(manifest_path) != manifest_hash:
        raise RuntimeError('manifest changed while being read')
    out = Path(args.output)
    freeze_path = out / 'frozen.json'
    frozen = json.loads(freeze_path.read_text())
    if (frozen['manifest_sha256'] != digest(manifest_path)
            or frozen['configuration']['classes'] != list(classes)
            or any(frozen.get(name) != digest(path) for name, path in code_paths.items())):
        raise ValueError('manifest or code differs from frozen selection')
    if frozen['versions'] != version_info():
        raise ValueError('software versions differ from frozen selection')
    if any((out / f'{split}_results.json').exists() for split in ('test', 'external')) or (out / 'evaluation_started.lock').exists():
        raise FileExistsError('evaluation already started; preserve and inspect the existing run')
    if not args.trust_local_artifacts:
        raise ValueError('evaluate requires --trust-local-artifacts; joblib can execute code: only trust a run you trained locally')
    if digest(out / 'preprocessing.npz') != frozen['preprocessor_sha256']:
        raise ValueError('preprocessor hash differs from freeze')
    for key, record in frozen['models'].items():
        if Path(record['file']).name != record['file'] or digest(out / record['file']) != record['sha256']:
            raise ValueError(f'{key}: model artifact hash differs from freeze')
    # Lock BEFORE opening either holdout. A failure requires documented investigation and a new run.
    with (out / 'evaluation_started.lock').open('x') as lock:
        lock.write('Holdout evaluation started; preserve this record.\n')
    frames, xs, ys = {}, {}, {}
    for split in SPLITS:
        require_all = split in ('train', 'validation') or (split == 'test' and require_test_class_coverage)
        frames[split], xs[split], ys[split] = load_split(manifest_path, manifest, split, require_all, classes=classes)
    assert_disjoint(frames)
    with np.load(out / 'preprocessing.npz', allow_pickle=False) as pre:
        median, mean, scale = pre['median'], pre['mean'], pre['scale']
    def transform(x):
        arr = x.to_numpy(dtype=np.float64)
        arr = np.where(np.isnan(arr), median, arr)
        return np.asarray((arr - mean) / scale, dtype=np.float32)
    va = transform(xs['validation'])
    holdouts = {split: transform(xs[split]) for split in ('test', 'external')}
    results = {s: {'selected': frozen['selected'], 'frozen_sha256': digest(freeze_path), 'models': {},
                   'observed_datasets': sorted(set(frames[s].Dataset)),
                   'note': 'Held-out outcomes are not used to reselect; independence depends on verified provenance.'} for s in holdouts}
    # These are exact artifacts created in the local training stage, not refits.
    for key, record in frozen['models'].items():
        print(f'Loading frozen candidate {key}', flush=True)
        model_path = out / record['file']
        if record['family'] == 'random_forest':
            model = joblib.load(model_path)  # Trusted local files only. Pickle can execute code.
        elif record['family'] == 'xgboost':
            model = xgboost.XGBClassifier()
            model.load_model(model_path)
        else:
            model = Network(record['family'], len(frozen['configuration']['features']), len(classes))
            model.load_state_dict(torch.load(model_path, map_location='cpu', weights_only=True))
        val_score = with_capture_metrics(ys['validation'], predict(record['family'], model, va, frozen['configuration']['batch_size']), frames['validation'], classes=classes)
        if val_score != record['validation']:
            raise ValueError(f'{key}: deterministic validation reproduction failed; do not use holdout results')
        for split, arr in holdouts.items():
            pred = predict(record['family'], model, arr, frozen['configuration']['batch_size'])
            results[split]['models'][key] = with_capture_metrics(ys[split], pred, frames[split], classes=classes)
    for split, result in results.items():
        write_json(out / f'{split}_results.json', result)
    print('Holdout results saved; selection remains frozen.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=('train', 'evaluate'))
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--trees', type=int, default=80)
    parser.add_argument('--epochs', type=int, default=8)
    parser.add_argument('--batch-size', type=int, default=512)
    parser.add_argument('--trust-local-artifacts', action='store_true', help='Only use artifacts you trained locally; joblib/pickle loading can execute code.')
    args = parser.parse_args()
    if min(args.trees, args.epochs, args.batch_size) < 1:
        parser.error('trees, epochs and batch-size must be positive')
    (train if args.stage == 'train' else evaluate)(args)

if __name__ == '__main__':
    main()
