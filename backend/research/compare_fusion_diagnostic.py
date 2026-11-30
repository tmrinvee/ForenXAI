"""Post-hoc benign anomaly/supervised fusion on the same capture folds."""
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer

from research.anomaly_triage import rank_score, select_threshold
from research.evaluate_robust_forest import development_subset, make
from research.training_experiment import FEATURES, file_hash, metrics


def main():
    path = Path('research/runs/stratified_development/train_sample.pkl')
    out = Path('research/runs/fusion_capture_diagnostic')
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output must be empty')
    out.mkdir(parents=True, exist_ok=True)
    data = development_subset(pd.read_pickle(path).reset_index(drop=True))
    y = data.target.to_numpy(); groups = data.capture.to_numpy()
    supervised = np.full(len(data), np.nan); anomaly = np.full(len(data), np.nan)
    for held in sorted(np.unique(groups)):
        print('held out', held, flush=True)
        inside = groups != held
        imp = SimpleImputer(strategy='median', keep_empty_features=True)
        x = imp.fit_transform(data.loc[inside, FEATURES]); xt = imp.transform(data.loc[~inside, FEATURES])
        forest = make('balanced_bootstrap_only'); forest.fit(x, y[inside], groups[inside])
        supervised[~inside] = forest.predict_proba(xt)[:, 1]
        benign = x[y[inside] == 0]
        iso = IsolationForest(n_estimators=128, max_samples=min(512, len(benign)), random_state=42, n_jobs=1)
        iso.fit(benign)
        anomaly[~inside] = rank_score(np.sort(-iso.score_samples(benign)), -iso.score_samples(xt))
    results = {}
    for weight in (0., .25, .5, .75, 1.):
        score = weight * supervised + (1-weight) * anomaly
        threshold = select_threshold(y, score, groups, limit=.05)
        subtypes = []
        for (capture, label), frame in data.groupby(['capture', 'Label'], sort=True):
            idx = frame.index.to_numpy()
            subtypes.append({'capture': capture, 'source_label': label, 'rows': len(idx),
                             'flagged': int(np.sum(score[idx] >= threshold)),
                             'flagged_fraction': float(np.mean(score[idx] >= threshold))})
        results[str(weight)] = {'threshold': threshold, 'metrics': metrics(y, score, groups, 0., threshold=threshold), 'subtypes': subtypes}
    report = {'scope': 'Post-hoc exploratory; mixture, threshold and reported scores share OOF labels. Not an independent test. Ranks are not calibrated probabilities.',
              'input_sha256': file_hash(path), 'code_sha256': {str(p): file_hash(p) for p in [__file__, 'research/anomaly_triage.py', 'research/robust_capture_forest.py', 'research/evaluate_robust_forest.py']},
              'seed': 42, 'results_by_supervised_weight': results}
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__':
    main()
