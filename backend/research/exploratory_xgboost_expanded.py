"""Exploratory XGBoost with additional unassigned rows from the same captures.

Select on the already-inspected validation split only; do not score test. This
does not validate candidate labels, the extractor, or capture independence.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import platform
import time
from pathlib import Path

for variable in ('OPENBLAS_NUM_THREADS', 'OMP_NUM_THREADS', 'MKL_NUM_THREADS'):
    os.environ.setdefault(variable, '1')
import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost
from xgboost import XGBClassifier
from research.multiclass_benchmark import metrics

CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
KEYS = ['CaptureID', 'FlowCSVRow', 'Label']
CONFIGS = [
    {'n_estimators': 128, 'max_depth': 4, 'learning_rate': .08, 'benign_weight': 1},
    {'n_estimators': 160, 'max_depth': 5, 'learning_rate': .06, 'benign_weight': 1},
    {'n_estimators': 128, 'max_depth': 5, 'learning_rate': .08, 'benign_weight': 2},
    {'n_estimators': 160, 'max_depth': 5, 'learning_rate': .08, 'benign_weight': 4},
    {'n_estimators': 160, 'max_depth': 6, 'learning_rate': .06, 'benign_weight': 2},
    {'n_estimators': 256, 'max_depth': 4, 'learning_rate': .05, 'benign_weight': 2},
]


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data-dir', type=Path, required=True)
    p.add_argument('--prior', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    if args.output.exists() and any(args.output.iterdir()):
        raise FileExistsError('Use a new, empty output directory')
    data_path = args.data_dir / 'candidate_flows.csv'
    meta = json.loads((args.data_dir / 'candidate_metadata.json').read_text())
    old = json.loads((args.prior / 'metrics.json').read_text())
    assignments_path = args.prior / 'split_assignments.csv'
    prep_path = args.prior / 'preprocessor.joblib'
    original_path = args.prior / 'xgboost__original.joblib'
    for path, expected in [(data_path, meta['output_sha256']),
                           (assignments_path, old['split_assignments_sha256']),
                           (prep_path, old['preprocessor_sha256']),
                           (original_path, old['models']['xgboost__original']['sha256'])]:
        if digest(path) != expected:
            raise ValueError(f'Hash mismatch: {path}')
    if meta['status'] != 'UNVERIFIED_EXPLORATORY_ONLY' or meta['classes'] != CLASSES:
        raise ValueError('Unexpected candidate status or classes')
    features = meta['feature_order']
    data = pd.read_csv(data_path, low_memory=False)
    assignments = pd.read_csv(assignments_path, dtype={'feature_vector_hash64': str})
    if assignments.duplicated(KEYS).any() or data.duplicated(KEYS).any():
        raise ValueError('Duplicate source-row identity')
    joined = data.merge(assignments[KEYS + ['split', 'feature_vector_hash64']], on=KEYS,
                        how='left', validate='one_to_one')
    if joined['split'].notna().sum() != len(assignments):
        raise ValueError('Prior assignments could not all be joined')
    # No assigned validation or test rows can enter the expanded training set.
    train = joined[joined['split'] == 'train'].copy()
    validation = joined[joined['split'] == 'validation'].copy()
    pool = joined[joined['split'].isna()].copy()
    extras = []
    for label in CLASSES:
        candidates = pool[pool.Label == label]
        extras.append(candidates.sample(n=min(10000, len(candidates)), random_state=42))
    extra = pd.concat(extras, ignore_index=True)
    all_train = pd.concat([train, extra], ignore_index=True)
    if set(map(tuple, all_train[KEYS].to_numpy())) & set(map(tuple, assignments.loc[assignments['split'].isin(['validation', 'test']), KEYS].to_numpy())):
        raise ValueError('Holdout row entered training')
    # Guard against duplicate numeric feature vectors even if the input changes.
    train_numeric = all_train[features].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
    validation_numeric = validation[features].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
    train_hashes = set(pd.util.hash_pandas_object(train_numeric, index=False).astype(str))
    holdout_hashes = set(assignments.loc[assignments['split'].isin(['validation', 'test']), 'feature_vector_hash64'])
    if train_hashes & holdout_hashes:
        raise ValueError('Training shares an exact feature vector with a held-out row')
    prep = joblib.load(prep_path)
    if prep['feature_order'] != features:
        raise ValueError('Preprocessor feature order mismatch')
    transform = lambda x: np.asarray(prep['scaler'].transform(prep['imputer'].transform(x)), dtype=np.float32)
    x_train, x_val = transform(train_numeric), transform(validation_numeric)
    mapping = {label: i for i, label in enumerate(CLASSES)}
    y_train = all_train.Label.map(mapping).to_numpy(dtype=np.int64)
    y_val = validation.Label.map(mapping).to_numpy(dtype=np.int64)
    original = joblib.load(original_path)
    before = metrics(y_val, original.predict(x_val), CLASSES)
    if not np.isclose(before['macro_f1_all_manifest_classes'], old['models']['xgboost__original']['validation']['macro_f1_all_manifest_classes'], rtol=0, atol=1e-12):
        raise ValueError('Original validation result did not reproduce')
    base_fp = before['benign_predicted_as_attack']
    base_attack_as_benign = sum(row[0] for row in before['confusion_matrix'][1:])
    args.output.mkdir(parents=True, exist_ok=True)
    all_train[KEYS].to_csv(args.output / 'training_rows.csv', index=False)
    records = []
    best_score, best_index, best_model = before['macro_f1_all_manifest_classes'], 0, original
    for index, config in enumerate(CONFIGS, 1):
        cfg = dict(config)
        weight = cfg.pop('benign_weight')
        model = XGBClassifier(**cfg, objective='multi:softprob', num_class=5,
                              eval_metric='mlogloss', tree_method='hist', n_jobs=1, random_state=42)
        t0 = time.perf_counter()
        model.fit(x_train, y_train, sample_weight=np.where(y_train == 0, weight, 1))
        result = metrics(y_val, model.predict(x_val), CLASSES)
        false_negative = sum(row[0] for row in result['confusion_matrix'][1:])
        eligible = result['benign_predicted_as_attack'] <= base_fp and false_negative <= base_attack_as_benign
        score = result['macro_f1_all_manifest_classes']
        records.append({'trial': index, 'configuration': config, 'training_seconds': time.perf_counter()-t0,
                        'eligible': eligible, 'attack_predicted_benign': false_negative, 'validation': result})
        print(f'Trial {index}: F1={score:.6f}, FP={result["benign_predicted_as_attack"]}, attack-as-benign={false_negative}, eligible={eligible}', flush=True)
        if eligible and score > best_score:
            best_score, best_index, best_model = score, index, model
    model_path = args.output / 'selected.joblib'
    joblib.dump(best_model, model_path)
    result = {'warning': 'EXPLORATORY ONLY: unverified candidate labels, known extractor defects, capture-overlapping and repeatedly inspected splits. No independent performance claim.',
              'selection_rule': 'Maximize validation macro-F1 subject to no more benign false positives or attack-as-benign errors than original. Original retained on ties or if no eligible improvement.',
              'test_scored': False, 'seed': 42, 'max_additional_rows_per_class': 10000,
              'training_count': len(all_train), 'additional_training_counts': {c: int((extra.Label == c).sum()) for c in CLASSES},
              'training_counts': {c: int((all_train.Label == c).sum()) for c in CLASSES},
              'baseline_validation': before, 'trials': records, 'selected_trial': best_index,
              'selected_validation_macro_f1': best_score, 'selected_model_sha256': digest(model_path),
              'training_rows_sha256': digest(args.output / 'training_rows.csv'),
              'input_sha256': {str(f): digest(f) for f in [data_path, assignments_path, prep_path, original_path, Path(__file__)]},
              'versions': {'python': platform.python_version(), 'numpy': np.__version__, 'pandas': pd.__version__, 'sklearn': sklearn.__version__, 'xgboost': xgboost.__version__}}
    (args.output / 'metrics.json').write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')
    print(f'Selected: {best_index}; validation macro-F1={best_score:.6f}', flush=True)


if __name__ == '__main__':
    main()
