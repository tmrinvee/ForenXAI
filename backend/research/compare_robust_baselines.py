"""Post-hoc shared-fold baseline and attack-subtype diagnostics; development only."""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer

from research.anomaly_triage import select_threshold
from research.evaluate_robust_forest import development_subset, make
from research.irf_reference import IRFReference
from research.training_experiment import FEATURES, file_hash, metrics


def build(name):
    if name == 'standard_rf':
        return RandomForestClassifier(n_estimators=8, max_depth=5, min_samples_leaf=20,
                                      max_features='sqrt', random_state=42, n_jobs=1)
    if name == 'approximate_irf':
        # Weight selected in earlier work after inspecting development results.
        return IRFReference(trees=8, max_depth=5, min_leaf=20, seed=42, penalty_weight=.001)
    return make(name)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data', default='research/runs/stratified_development/train_sample.pkl')
    p.add_argument('--output', default='research/runs/shared_baseline_diagnostic')
    args = p.parse_args()
    out = Path(args.output)
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output must be empty')
    out.mkdir(parents=True, exist_ok=True)
    train = development_subset(pd.read_pickle(args.data).reset_index(drop=True))
    groups = train.capture.to_numpy()
    labels = train.target.to_numpy()
    names = ['standard_rf', 'approximate_irf', 'balanced_bootstrap_only', 'balanced_capture_margin']
    report = {'scope': 'Post-hoc development comparison; threshold selection and evaluation use the same OOF labels. Not an independent test.',
              'input_sha256': file_hash(args.data), 'seed': 42,
              'code_sha256': {str(p): file_hash(p) for p in [__file__, 'research/irf_reference.py', 'research/robust_capture_forest.py', 'research/evaluate_robust_forest.py', 'research/anomaly_triage.py']},
              'limitations': 'Approximate IRF is not author code or a validated reproduction; IRF weight chosen post hoc. sklearn RF uses different candidate splits and bootstrap. Eight trees, one seed, class-stratified subset; captures and attack types are confounded.', 'models': {}}
    for name in names:
        scores = np.full(len(train), np.nan)
        for held in sorted(np.unique(groups)):
            print(name, held, flush=True)
            inside = groups != held
            imputer = SimpleImputer(strategy='median', keep_empty_features=True)
            x = imputer.fit_transform(train.loc[inside, FEATURES])
            xt = imputer.transform(train.loc[~inside, FEATURES])
            model = build(name)
            if name == 'standard_rf':
                model.fit(x, labels[inside])
            else:
                model.fit(x, labels[inside], groups[inside])
            scores[~inside] = model.predict_proba(xt)[:, 1]
        threshold = select_threshold(labels, scores, groups, limit=.05)
        subtype = []
        for (capture, label), frame in train.groupby(['capture', 'Label'], sort=True):
            indices = frame.index.to_numpy()
            s = scores[indices]
            subtype.append({'capture': capture, 'source_label': label, 'rows': len(indices),
                            'flagged': int(np.sum(s >= threshold)),
                            'flagged_fraction': float(np.mean(s >= threshold)),
                            'median_score': float(np.median(s)), 'maximum_score': float(np.max(s))})
        report['models'][name] = {'threshold': threshold, 'oof_metrics': metrics(labels, scores, groups, 0., threshold=threshold),
                                   'subtypes': subtype}
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__':
    main()
