"""Independent artifact verification and one post-selection descriptive test.

The test was already inspected in an earlier run, shares captures with training,
and has unverified labels. It is not an independent generalization evaluation.
Run from backend. Do not tune or alter model selection using these test results.
"""
import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from research.multiclass_benchmark import metrics

CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--prior', type=Path, required=True)
    parser.add_argument('--followup', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError('Refusing to overwrite the verification record')
    source = args.data_dir / 'candidate_flows.csv'
    split = args.prior / 'split_assignments.csv'
    prep_path = args.prior / 'preprocessor.joblib'
    baseline_path = args.prior / 'xgboost__original.joblib'
    chosen_path = args.followup / 'selected_xgboost.joblib'
    followup_path = args.followup / 'metrics.json'
    followup = json.loads(followup_path.read_text())
    metadata = json.loads((args.data_dir / 'candidate_metadata.json').read_text())
    checks = {source: followup['dataset_sha256'], split: followup['split_sha256'],
              prep_path: followup['preprocessor_sha256'],
              baseline_path: followup['baseline']['sha256'],
              chosen_path: followup['selected_model_sha256']}
    for path, expected in checks.items():
        if sha256(path) != expected:
            raise ValueError(f'Hash mismatch: {path}')
    if metadata['output_sha256'] != checks[source] or metadata['classes'] != CLASSES:
        raise ValueError('Candidate metadata mismatch')
    scores = [followup['baseline']['validation']['macro_f1_all_manifest_classes']]
    scores.extend(record['validation']['macro_f1_all_manifest_classes'] for record in followup['trials'])
    best_index = max(range(len(scores)), key=lambda i: (scores[i], -i))
    if best_index != followup['selected_trial'] or not np.isclose(
        scores[best_index], followup['selected_validation_macro_f1'], atol=1e-12, rtol=0
    ):
        raise ValueError('Selected trial is inconsistent with recorded validation scores')
    assignments = pd.read_csv(split, dtype={'feature_vector_hash64': str})
    data = pd.read_csv(source, low_memory=False)
    keys = ['CaptureID', 'FlowCSVRow', 'Label']
    joined = assignments.merge(data, on=keys, how='left', validate='one_to_one', indicator=True)
    if len(joined) != len(assignments) or not (joined['_merge'] == 'both').all():
        raise ValueError('Sample rows do not match assignments')
    if assignments.groupby('feature_vector_hash64')['split'].nunique().max() != 1:
        raise ValueError('Identical feature hash found in multiple splits')
    features = metadata['feature_order']
    numeric = joined[features].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
    actual_hash = pd.util.hash_pandas_object(numeric, index=False).astype(str)
    if not (actual_hash == joined['feature_vector_hash64']).all():
        raise ValueError('Assigned feature hash does not reproduce')
    prep = joblib.load(prep_path)
    if prep['feature_order'] != features:
        raise ValueError('Feature schema mismatch')
    models = {'original': joblib.load(baseline_path), 'selected': joblib.load(chosen_path)}
    records = {}
    paired = {}
    for partition in ('validation', 'test'):
        mask = joined['split'] == partition
        values = np.asarray(prep['scaler'].transform(prep['imputer'].transform(numeric.loc[mask])), dtype=np.float32)
        y = joined.loc[mask, 'Label'].map({label: i for i, label in enumerate(CLASSES)}).to_numpy()
        pred = {name: model.predict(values) for name, model in models.items()}
        records[partition] = {name: metrics(y, p, CLASSES) for name, p in pred.items()}
        before, after = pred['original'] == y, pred['selected'] == y
        paired[partition] = {'both_correct': int((before & after).sum()),
                             'only_original_correct': int((before & ~after).sum()),
                             'only_selected_correct': int((~before & after).sum()),
                             'both_incorrect': int((~before & ~after).sum()),
                             'different_predictions': int((pred['original'] != pred['selected']).sum())}
    for name, expected in [('original', followup['baseline']['validation']),
                           ('selected', followup['baseline']['validation'] if best_index == 0
                            else followup['trials'][best_index - 1]['validation'])]:
        observed = records['validation'][name]
        if observed['confusion_matrix'] != expected['confusion_matrix'] or not np.isclose(
            observed['macro_f1_all_manifest_classes'], expected['macro_f1_all_manifest_classes'], atol=1e-12, rtol=0
        ):
            raise ValueError(f'{name} validation metrics failed to reproduce')
    output = {'scope': 'Descriptive audit after validation-only selection. The earlier test was already examined, shares captures with training, and has unverified labels and defective features. Not independent validation or proof of superiority.',
              'selection': 'Follow-up model and validation selection were frozen before this separate audit; test scores did not determine the selected trial.',
              'selected_trial': best_index, 'validation_search_trials': len(followup['trials']),
              'class_order': CLASSES, 'results': records, 'paired_correctness': paired,
              'input_sha256': {str(path): sha256(path) for path in [*checks, followup_path, Path(__file__)]}}
    args.output.write_text(json.dumps(output, indent=2, allow_nan=False) + '\n')
    print(json.dumps({'selected_trial': best_index, 'results': records, 'paired_correctness': paired}, indent=2))


if __name__ == '__main__':
    main()
