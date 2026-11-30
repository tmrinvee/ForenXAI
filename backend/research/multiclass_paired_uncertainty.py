"""Post-hoc paired cluster bootstrap of the already-inspected TRUSTLab test split.

Exact feature-vector duplicates are resampled together. This is NOT an independent
capture-level evaluation, and the intervals do not cover training/model selection,
source dataset bias, cross-session dependence or deployment domain shift.
"""
import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

from multiclass_benchmark import read_frame, predict, sha256


def macro_f1(cm):
    denom = cm.sum(axis=0) + cm.sum(axis=1)
    scores = np.divide(2 * np.diag(cm), denom, out=np.zeros(len(denom), dtype=float), where=denom != 0)
    return float(scores.mean())


def metric_values(cm, benign):
    support = cm[benign].sum()
    return {
        'macro_f1': macro_f1(cm),
        'accuracy': float(np.trace(cm) / cm.sum()),
        'benign_false_positive_rate': float((support - cm[benign, benign]) / support) if support else float('nan'),
    }


def run(args):
    output = Path(args.output)
    if output.exists():
        raise FileExistsError(f'Refusing to overwrite existing evidence: {output}')
    run_dir, sample_dir = Path(args.run_dir), Path(args.sample_dir)
    frozen = json.loads((run_dir / 'frozen.json').read_text())
    prior = json.loads((run_dir / 'test_results.json').read_text())
    if sha256(run_dir / 'frozen.json') != prior['frozen_sha256']:
        raise ValueError('Frozen configuration hash mismatch')
    if sha256(sample_dir / 'test.pkl') != prior['test_sha256']:
        raise ValueError('Test file hash mismatch')
    if sha256(run_dir / 'preprocessor.joblib') != frozen['preprocessor_sha256']:
        raise ValueError('Preprocessor hash mismatch')
    config = frozen['configuration']
    classes, features = config['classes'], config['features']
    xdf, y = read_frame(sample_dir / 'test.pkl', features, classes)
    raw = xdf.fillna(0).to_numpy(dtype='<f8', copy=True)
    raw[raw == 0] = 0
    fps = [hashlib.blake2b(row.tobytes(), digest_size=16).hexdigest() for row in raw]
    _, cluster = np.unique(fps, return_inverse=True)
    n_clusters = int(cluster.max() + 1)
    pre = joblib.load(run_dir / 'preprocessor.joblib')
    x = np.asarray(pre['scaler'].transform(pre['imputer'].transform(xdf)), dtype=np.float32)
    names = ['xgboost__tuned', 'xgboost__original', 'random_forest__original']
    preds = {}
    for name in names:
        rec = frozen['models'][name]
        path = run_dir / rec['file']
        if sha256(path) != rec['sha256']:
            raise ValueError(f'Model hash mismatch: {name}')
        preds[name] = predict(rec['family'], joblib.load(path), x, config['batch_size'])
        cm = confusion_matrix(y, preds[name], labels=np.arange(len(classes)))
        if not np.array_equal(cm, np.asarray(prior['models'][name]['confusion_matrix'])):
            raise ValueError(f'Recomputed confusion matrix differs from saved result: {name}')
    benign = classes.index('Benign')
    nclass = len(classes)
    codes = {name: y * nclass + pred for name, pred in preds.items()}
    point = {name: metric_values(np.bincount(code, minlength=nclass*nclass).reshape(nclass,nclass), benign) for name, code in codes.items()}
    comparisons = ['xgboost__original', 'random_forest__original']
    diffs = {name: {metric: [] for metric in point[name]} for name in comparisons}
    rng = np.random.default_rng(args.seed)
    for _ in range(args.replicates):
        # Draw clusters, not individual flows, so identical rows remain together.
        cluster_counts = np.bincount(rng.integers(n_clusters, size=n_clusters), minlength=n_clusters)
        weights = cluster_counts[cluster]
        scores = {name: metric_values(np.bincount(code, weights=weights, minlength=nclass*nclass).reshape(nclass,nclass), benign) for name,code in codes.items()}
        for name in comparisons:
            for metric in diffs[name]:
                diffs[name][metric].append(scores['xgboost__tuned'][metric] - scores[name][metric])
    summary = {}
    for name in comparisons:
        summary[name] = {}
        for metric, samples in diffs[name].items():
            samples = np.asarray(samples)
            samples = samples[np.isfinite(samples)]
            summary[name][metric] = {
                'point_difference_tuned_minus_baseline': point['xgboost__tuned'][metric] - point[name][metric],
                'percentile_95_ci': np.quantile(samples, [.025,.975]).tolist(),
                'finite_replicates': len(samples),
            }
    benign_mask = y == benign
    target_fp = preds['xgboost__tuned'][benign_mask] != benign
    discordance = {}
    for name in comparisons:
        baseline_fp = preds[name][benign_mask] != benign
        discordance[name] = {'both_false_positive': int(np.sum(target_fp & baseline_fp)),
                             'tuned_only_false_positive': int(np.sum(target_fp & ~baseline_fp)),
                             'baseline_only_false_positive': int(np.sum(~target_fp & baseline_fp))}
    report = {'analysis_type': 'post-hoc paired exact-feature-vector-cluster bootstrap on previously inspected internal test',
              'replicates': args.replicates, 'seed': args.seed, 'rows': int(len(y)), 'exact_vector_clusters': n_clusters,
              'cluster_method': 'Sample same number of unique exact-feature-vector clusters with replacement; rows within each cluster move together, preserving paired model predictions.',
              'sampling_caveat': 'A non-stratified cluster bootstrap reflects the balanced sampled dataset; it does not reproduce population prevalence.',
              'limitations': ['Post-hoc descriptive analysis; test had already been inspected.',
                  'The data are not independent captures, and related nonidentical flows may cross splits and bootstrap clusters.',
                  'Intervals condition on fixed trained models and do not include training, model selection, domain shift, source labeling, or feature extraction uncertainty.',
                  'Comparison budgets differ; intervals do not establish superiority across datasets or applicability to the installed app.'],
              'artifact_sha256': {'frozen': sha256(run_dir / 'frozen.json'), 'test': sha256(sample_dir / 'test.pkl')},
              'point_metrics': point, 'paired_differences': summary, 'benign_discordant_counts': discordance}
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x') as f:
        json.dump(report, f, indent=2, allow_nan=False)
        f.write('\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir', default='backend/research/runs/trustlab_multiclass_compare_v1')
    parser.add_argument('--sample-dir', default='backend/research/runs/trustlab_multiclass_sample_v2')
    parser.add_argument('--output', default='backend/research/runs/trustlab_multiclass_uncertainty_v1/paired_bootstrap.json')
    parser.add_argument('--replicates', type=int, default=5000)
    parser.add_argument('--seed', type=int, default=20261126)
    args = parser.parse_args()
    if args.replicates < 100:
        parser.error('at least 100 replicates required')
    run(args)
