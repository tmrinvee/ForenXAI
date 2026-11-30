"""Exploratory tuning: unverified labels, defective extractor, capture-overlapping splits.

This follow-up reuses the earlier training/validation rows. The earlier test was
already inspected and cannot be a final independent test. No test rows are scored.
"""
import argparse
import hashlib
import json
import os
import platform
import time
from pathlib import Path

for name in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'):
    os.environ.setdefault(name, '1')
import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost
from xgboost import XGBClassifier
from research.multiclass_benchmark import metrics

CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
WARNING = ('EXPLORATORY ONLY. Candidate labels are unverified, extractor has known defects, '
           'and splits share captures. This repeatedly inspected validation split is used for '
           'tuning; no independent test is performed. Results cannot prove general superiority.')


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--prior', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists() and any(args.output.iterdir()):
        raise FileExistsError('Use a new or empty output directory')
    metadata_file = args.data_dir / 'candidate_metadata.json'
    data_file = args.data_dir / 'candidate_flows.csv'
    split_file = args.prior / 'split_assignments.csv'
    preprocessor_file = args.prior / 'preprocessor.joblib'
    baseline_file = args.prior / 'xgboost__original.joblib'
    prior_metrics = json.loads((args.prior / 'metrics.json').read_text())
    metadata = json.loads(metadata_file.read_text())
    for file, expected in ((data_file, metadata['output_sha256']),
                           (split_file, prior_metrics['split_assignments_sha256']),
                           (preprocessor_file, prior_metrics['preprocessor_sha256']),
                           (baseline_file, prior_metrics['models']['xgboost__original']['sha256'])):
        if sha256(file) != expected:
            raise ValueError(f'Input hash does not match previous record: {file}')
    if metadata['status'] != 'UNVERIFIED_EXPLORATORY_ONLY' or metadata['classes'] != CLASSES:
        raise ValueError('Unexpected data status or class order')
    features = metadata['feature_order']
    assignment = pd.read_csv(split_file)
    assignment = assignment[assignment['split'].isin(['train', 'validation'])].copy()
    data = pd.read_csv(data_file, low_memory=False)
    keys = ['CaptureID', 'FlowCSVRow', 'Label']
    if assignment.duplicated(keys).any() or data.duplicated(keys).any():
        raise ValueError('Capture/row/label identity is not unique')
    joined = assignment.merge(data, on=keys, how='left', validate='one_to_one', indicator=True)
    if (joined['_merge'] != 'both').any() or len(joined) != len(assignment):
        raise ValueError('Cannot reproduce prior split rows')
    numerical = joined[features].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
    hashes = pd.util.hash_pandas_object(numerical, index=False).astype(str)
    if not (hashes == joined['feature_vector_hash64'].astype(str)).all():
        raise ValueError('Feature-vector hash differs from original split assignment')
    prep = joblib.load(preprocessor_file)
    if prep['feature_order'] != features:
        raise ValueError('Feature order differs from prior fitted preprocessor')
    matrices, labels = {}, {}
    for split in ('train', 'validation'):
        mask = joined['split'] == split
        matrices[split] = np.asarray(prep['scaler'].transform(prep['imputer'].transform(numerical.loc[mask])), dtype=np.float32)
        labels[split] = np.asarray([CLASSES.index(x) for x in joined.loc[mask, 'Label']], dtype=np.int64)
    y_val = labels['validation']
    original = joblib.load(baseline_file)
    baseline = metrics(y_val, original.predict(matrices['validation']), CLASSES)
    earlier_score = prior_metrics['models']['xgboost__original']['validation']['macro_f1_all_manifest_classes']
    if not np.isclose(baseline['macro_f1_all_manifest_classes'], earlier_score, atol=1e-12, rtol=0):
        raise ValueError('Original validation result could not be reproduced')
    configs = [
        {'n_estimators': 64, 'max_depth': 4, 'learning_rate': .1},
        {'n_estimators': 128, 'max_depth': 4, 'learning_rate': .1},
        {'n_estimators': 128, 'max_depth': 4, 'learning_rate': .05},
        {'n_estimators': 64, 'max_depth': 6, 'learning_rate': .1},
        {'n_estimators': 128, 'max_depth': 6, 'learning_rate': .05},
        {'n_estimators': 128, 'max_depth': 5, 'learning_rate': .08},
        {'n_estimators': 96, 'max_depth': 5, 'learning_rate': .1, 'min_child_weight': 3},
        {'n_estimators': 128, 'max_depth': 5, 'learning_rate': .08, 'subsample': .85, 'colsample_bytree': .85},
    ]
    args.output.mkdir(parents=True, exist_ok=True)
    records = []
    best = (earlier_score, 0, original)
    for i, cfg in enumerate(configs, 1):
        model = XGBClassifier(**cfg, objective='multi:softprob', num_class=len(CLASSES),
                              eval_metric='mlogloss', tree_method='hist', n_jobs=1, random_state=42)
        start = time.perf_counter()
        model.fit(matrices['train'], labels['train'])
        elapsed = time.perf_counter() - start
        result = metrics(y_val, model.predict(matrices['validation']), CLASSES)
        score = result['macro_f1_all_manifest_classes']
        records.append({'trial': i, 'parameters': cfg, 'training_seconds': elapsed, 'validation': result})
        print(f'Trial {i}/{len(configs)}: macro-F1={score:.8f}; benign FPR={result["benign_as_attack_false_positive_rate"]:.5f}', flush=True)
        if score > best[0]:
            best = (score, i, model)
    selected_score, selected_trial, selected_model = best
    selected_file = args.output / 'selected_xgboost.joblib'
    joblib.dump(selected_model, selected_file)
    flat = []
    for record in records:
        val = record['validation']
        flat.append({'trial': record['trial'], 'parameters': json.dumps(record['parameters'], sort_keys=True),
                     'training_seconds': record['training_seconds'], 'validation_macro_f1': val['macro_f1_all_manifest_classes'],
                     'validation_accuracy': val['accuracy'], 'validation_benign_fpr': val['benign_as_attack_false_positive_rate'],
                     'validation_benign_support': val['benign_support'], 'selected': record['trial'] == selected_trial})
    pd.DataFrame(flat).to_csv(args.output / 'trials.csv', index=False)
    output = {'warning': WARNING, 'purpose': 'Further exploratory tuning of the previously best model',
              'selection_rule': 'Highest validation macro-F1 over baseline and eight trial configurations; baseline wins ties, otherwise earliest trial wins ties.',
              'test_data_used': False,
              'test_limitation': 'Previous study reported within-capture test scores. That test is already inspected and is not an independent final holdout.',
              'baseline': {'model': 'previous XGBoost original', 'validation': baseline,
                           'source_file': str(baseline_file), 'sha256': sha256(baseline_file)},
              'selected_trial': selected_trial, 'selected_validation_macro_f1': selected_score,
              'improvement_vs_baseline_validation_macro_f1': selected_score - earlier_score,
              'selected_model_sha256': sha256(selected_file), 'trials': records,
              'partition_sizes': {s: len(labels[s]) for s in labels}, 'class_order': CLASSES,
              'dataset_sha256': sha256(data_file), 'split_sha256': sha256(split_file),
              'preprocessor_sha256': sha256(preprocessor_file), 'script_sha256': sha256(__file__),
              'versions': {'python': platform.python_version(), 'pandas': pd.__version__,
                           'numpy': np.__version__, 'sklearn': sklearn.__version__, 'xgboost': xgboost.__version__}}
    (args.output / 'metrics.json').write_text(json.dumps(output, indent=2, allow_nan=False) + '\n')
    print(f'Selected trial {selected_trial}: {selected_score:.8f}; baseline {earlier_score:.8f}', flush=True)


if __name__ == '__main__':
    main()
