"""Post-hoc XGBoost class-score adjustment on inspected validation data only.

This is a development diagnostic, not model evaluation or calibration. Grid-search
selection and reporting reuse the same validation labels and are optimistic.
"""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path

for name in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'):
    os.environ.setdefault(name, '1')
import joblib
import numpy as np
import pandas as pd
from research.multiclass_benchmark import metrics

CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
GRID = [0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 2.0]


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1024*1024), b''):
            h.update(block)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data-dir', type=Path, required=True)
    p.add_argument('--prior', type=Path, required=True)
    p.add_argument('--followup', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.output.exists() and any(a.output.iterdir()):
        raise FileExistsError('Output must be empty')
    metadata_path, data_path = a.data_dir/'candidate_metadata.json', a.data_dir/'candidate_flows.csv'
    split_path, prep_path = a.prior/'split_assignments.csv', a.prior/'preprocessor.joblib'
    baseline_path, model_path = a.prior/'xgboost__original.joblib', a.followup/'selected_xgboost.joblib'
    meta, prior, follow = [json.loads(x.read_text()) for x in [metadata_path, a.prior/'metrics.json', a.followup/'metrics.json']]
    for path, expected in [(data_path, meta['output_sha256']), (split_path, prior['split_assignments_sha256']),
                           (prep_path, prior['preprocessor_sha256']), (baseline_path, prior['models']['xgboost__original']['sha256']),
                           (model_path, follow['selected_model_sha256'])]:
        if digest(path) != expected: raise ValueError(f'Hash mismatch: {path}')
    if meta['classes'] != CLASSES or meta['status'] != 'UNVERIFIED_EXPLORATORY_ONLY':
        raise ValueError('Unexpected class order or research status')
    # Only validation rows are joined for model predictions; no test metrics computed.
    assignment = pd.read_csv(split_path)
    assignment = assignment.loc[assignment['split'] == 'validation'].copy()
    keys = ['CaptureID', 'FlowCSVRow', 'Label']
    data = pd.read_csv(data_path, low_memory=False)
    joined = assignment.merge(data, on=keys, how='left', validate='one_to_one', indicator=True)
    if (joined['_merge'] != 'both').any(): raise ValueError('Missing validation rows')
    values = joined[meta['feature_order']].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
    hashes = pd.util.hash_pandas_object(values, index=False).astype(str)
    if not (hashes == joined['feature_vector_hash64'].astype(str)).all(): raise ValueError('Feature hash mismatch')
    pre = joblib.load(prep_path)
    if pre['feature_order'] != meta['feature_order']: raise ValueError('Feature order mismatch')
    x = np.asarray(pre['scaler'].transform(pre['imputer'].transform(values)), dtype=np.float32)
    y = np.asarray([CLASSES.index(z) for z in joined['Label']])
    original = joblib.load(baseline_path)
    model = joblib.load(model_path)
    probability = model.predict_proba(x)
    baseline_predictions = original.predict(x)
    original_metrics = metrics(y, baseline_predictions, CLASSES)
    base = metrics(y, model.predict(x), CLASSES)
    original_false_neg = int(((y != 0) & (baseline_predictions == 0)).sum())
    original_false_pos = int(((y == 0) & (baseline_predictions != 0)).sum())
    records = []
    # Brute Force multiplier is held at 1; uniform rescaling would be redundant.
    for other in itertools.product(GRID, repeat=4):
        weights = np.array([other[0], other[1], other[2], 1.0, other[3]])
        pred = (probability * weights).argmax(axis=1)
        cm = np.bincount(y * 5 + pred, minlength=25).reshape(5, 5)
        tp = np.diag(cm)
        den = cm.sum(axis=0) + cm.sum(axis=1)
        f1 = np.divide(2*tp, den, out=np.zeros(5, dtype=float), where=den!=0).mean()
        fn = int(cm[1:,0].sum())
        fp = int(cm[0,1:].sum())
        feasible = fn <= original_false_neg and fp <= original_false_pos
        records.append({'weights': weights.tolist(), 'macro_f1': float(f1), 'accuracy': float(tp.sum()/len(y)),
                        'benign_false_positives': fp, 'attacks_predicted_benign': fn, 'eligible': feasible})
    eligible = [r for r in records if r['eligible']]
    # Fixed tie-break prefers smaller deviations from default weights, then grid order.
    winner = max(eligible, key=lambda r: (r['macro_f1'], -sum(abs(np.log(r['weights']))))) if eligible else None
    if winner is None: raise RuntimeError('No feasible candidate')
    final_pred = (probability * np.array(winner['weights'])).argmax(axis=1)
    adjusted = metrics(y, final_pred, CLASSES)
    report = {'warning': 'EXPLORATORY: Unverified labels, defective feature extractor, validation repeatedly inspected, capture-overlapping partitions. Search and reporting use the same validation labels. This cannot establish generalization or superiority.',
              'selection': '2401 fixed probability multipliers; maximize validation macro-F1 subject to validation attack-as-benign and benign-as-attack counts not exceeding original XGBoost, ties prefer multipliers closer to one. Brute Force multiplier fixed at 1 for identifiability.',
              'probability_note': 'Multiplication changes the decision scores; the adjusted scores are not calibrated probabilities.',
              'test_data_scored': False, 'grid': GRID, 'trials': len(records), 'eligible_trials': len(eligible),
              'validation': {'original': original_metrics, 'tuned_unadjusted': base, 'tuned_adjusted': adjusted},
              'selected': winner, 'baseline_attack_as_benign_count': original_false_neg,
              'model_sha256': digest(model_path), 'data_sha256': digest(data_path), 'split_sha256': digest(split_path),
              'preprocessor_sha256': digest(prep_path), 'script_sha256': digest(__file__)}
    a.output.mkdir(parents=True, exist_ok=True)
    (a.output/'validation_diagnostic.json').write_text(json.dumps(report, indent=2, allow_nan=False)+'\n')
    pd.DataFrame(records).to_csv(a.output/'validation_grid.csv', index=False)
    print(json.dumps({'selected': winner, 'original_macro_f1': original_metrics['macro_f1_all_manifest_classes'],
                      'tuned_unadjusted_macro_f1': base['macro_f1_all_manifest_classes'],
                      'original_fn': original_false_neg, 'original_fp': original_false_pos,
                      'eligible': len(eligible)}, indent=2))

if __name__ == '__main__': main()
