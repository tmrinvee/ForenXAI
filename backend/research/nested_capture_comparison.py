"""Post-hoc, nested capture comparison; no independent external validation."""
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer

from research.anomaly_triage import select_threshold
from research.evaluate_robust_forest import development_subset, make
from research.hybrid_separation_forest import HybridSeparationForest
from research.training_experiment import FEATURES, file_hash, metrics


def build(name):
    if name == 'standard_rf':
        return RandomForestClassifier(n_estimators=8, max_depth=5, min_samples_leaf=20,
                                      max_features='sqrt', random_state=42, n_jobs=1)
    if name == 'balanced_only':
        return make('balanced_bootstrap_only')
    if name == 'hybrid_separation':
        return HybridSeparationForest(trees=8, seed=42, separation_weight=.1)
    raise ValueError(name)


def predict_fold(data, training, held, name):
    imp = SimpleImputer(strategy='median', keep_empty_features=True)
    x = imp.fit_transform(data.loc[training, FEATURES])
    xt = imp.transform(data.loc[held, FEATURES])
    model = build(name)
    if name == 'standard_rf':
        model.fit(x, data.loc[training, 'target'])
    else:
        model.fit(x, data.loc[training, 'target'], data.loc[training, 'capture'])
    return model.predict_proba(xt)[:, 1], model


def main():
    path = Path('research/runs/stratified_development/train_sample.pkl')
    out = Path('research/runs/nested_hybrid_development')
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output must be empty')
    out.mkdir(parents=True, exist_ok=True)
    data = development_subset(pd.read_pickle(path).reset_index(drop=True))
    y = data.target.to_numpy(); groups = data.capture.to_numpy()
    report = {'scope': 'Post-hoc development experiment. Each outer capture is excluded from training and threshold selection, but data and model designs were previously examined; not independent validation.',
              'input_sha256': file_hash(path), 'seed': 42, 'trees': 8,
              'limitations': 'Stratified subset; single seed; attack labels confounded with capture day; inner FPR caps are sample estimates; class-balanced scores not calibrated; no untouched dataset.',
              'code_sha256': {str(p): file_hash(p) for p in [__file__, 'research/hybrid_separation_forest.py', 'research/minimax_separation_forest.py', 'research/robust_capture_forest.py', 'research/evaluate_robust_forest.py', 'research/anomaly_triage.py']},
              'models': {}}
    for name in ('standard_rf', 'balanced_only', 'hybrid_separation'):
        predicted = np.zeros(len(data), dtype=int); scores = np.full(len(data), np.nan); folds = []
        for outer in sorted(np.unique(groups)):
            started = time.perf_counter(); outer_train = groups != outer; inner_oof = np.full(len(data), np.nan)
            for inner in sorted(np.unique(groups[outer_train])):
                fit = outer_train & (groups != inner); held = outer_train & (groups == inner)
                inner_oof[held], _ = predict_fold(data, fit, held, name)
            threshold = select_threshold(y[outer_train], inner_oof[outer_train], groups[outer_train], limit=.05)
            test = ~outer_train
            scores[test], model = predict_fold(data, outer_train, test, name)
            predicted[test] = scores[test] >= threshold
            folds.append({'capture': outer, 'threshold': threshold, 'rows': int(test.sum()),
                          'train_seconds_total': time.perf_counter()-started,
                          'splits': getattr(model, 'split_count_', None),
                          'capture_support_splits': getattr(model, 'supported_split_count_', None)})
            print(name, outer, flush=True)
        # Outer folds have different thresholds, so evaluate binary predictions directly.
        outer_metrics = metrics(y, predicted.astype(float), groups, 0., threshold=.5)
        subtype = []
        for (capture, label), frame in data.groupby(['capture', 'Label'], sort=True):
            idx = frame.index.to_numpy()
            subtype.append({'capture': capture, 'label': label, 'rows': len(idx),
                            'flagged': int(predicted[idx].sum())})
        report['models'][name] = {'outer_metrics': outer_metrics, 'folds': folds, 'subtypes': subtype}
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__':
    main()
