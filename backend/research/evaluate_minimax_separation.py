"""Development-only comparison of maximin separation with existing baselines."""
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer

from research.anomaly_triage import select_threshold
from research.evaluate_robust_forest import development_subset
from research.minimax_separation_forest import MinimaxSeparationForest
from research.training_experiment import FEATURES, file_hash, metrics


def main():
    path = Path('research/runs/stratified_development/train_sample.pkl')
    out = Path('research/runs/minimax_separation_development')
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output must be empty')
    out.mkdir(parents=True, exist_ok=True)
    data = development_subset(pd.read_pickle(path).reset_index(drop=True))
    y = data.target.to_numpy(); groups = data.capture.to_numpy()
    score = np.full(len(data), np.nan); folds = []
    for held in sorted(np.unique(groups)):
        print('held out', held, flush=True)
        inside = groups != held
        imp = SimpleImputer(strategy='median', keep_empty_features=True)
        x = imp.fit_transform(data.loc[inside, FEATURES]); xt = imp.transform(data.loc[~inside, FEATURES])
        model = MinimaxSeparationForest(trees=8, seed=42)
        model.fit(x, y[inside], groups[inside])
        score[~inside] = model.predict_proba(xt)[:, 1]
        folds.append({'held_out': held, 'splits': model.split_count_})
    threshold = select_threshold(y, score, groups, limit=.05)
    subtypes = []
    for (capture, label), frame in data.groupby(['capture', 'Label'], sort=True):
        idx = frame.index.to_numpy()
        subtypes.append({'capture': capture, 'source_label': label, 'rows': len(idx),
                         'flagged': int(np.sum(score[idx] >= threshold))})
    report = {'scope': 'Post-hoc exploratory evaluation on previously inspected data. OOF labels select threshold and report metrics, so results are optimistic; not independent validation.',
              'input_sha256': file_hash(path), 'code_sha256': {str(p): file_hash(p) for p in [__file__, 'research/minimax_separation_forest.py', 'research/robust_capture_forest.py', 'research/evaluate_robust_forest.py', 'research/anomaly_triage.py']},
              'trees': 8, 'seed': 42, 'threshold': threshold, 'folds': folds,
              'metrics': metrics(y, score, groups, 0., threshold=threshold), 'subtypes': subtypes}
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__':
    main()
