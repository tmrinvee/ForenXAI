"""Post-hoc nested-capture diagnostic for a benign lower-tail detector."""
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer

from research.anomaly_triage import select_threshold
from research.benign_tail_detector import BenignTailDetector
from research.evaluate_robust_forest import development_subset
from research.training_experiment import FEATURES, file_hash, metrics
from research.xgb_anomaly_detector import XGBAnomalyDetector


def fit_score(data, train, held):
    imp = SimpleImputer(strategy='median', keep_empty_features=True)
    x = imp.fit_transform(data.loc[train, FEATURES]); xt = imp.transform(data.loc[held, FEATURES])
    y = data.loc[train, 'target'].to_numpy()
    model = XGBAnomalyDetector(seed=42).fit(x, y, data.loc[train, 'capture'])
    tail = BenignTailDetector().fit(x[y == 0])
    sup, iso = model.score_components(xt)
    return np.column_stack([sup, iso, tail.score(xt)])


def main():
    source = Path('research/runs/stratified_development/train_sample.pkl')
    out = Path('research/runs/benign_tail_posthoc')
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output must be empty')
    out.mkdir(parents=True, exist_ok=True)
    data = development_subset(pd.read_pickle(source).reset_index(drop=True))
    y = data.target.to_numpy(); groups = data.capture.to_numpy(); n = len(data)
    # Total empirical inner cap <= 15%; all configurations are exploratory.
    configs = {'baseline_xgb_iso_10_5': ((0, .10), (1, .05)),
               'xgb_tail_10_5': ((0, .10), (2, .05)),
               'xgb_iso_tail_8_3_4': ((0, .08), (1, .03), (2, .04)),
               'tail_only_15': ((2, .15),)}
    predictions = {name: np.zeros(n, dtype=int) for name in configs}
    folds = {name: [] for name in configs}
    for outer in sorted(np.unique(groups)):
        inside = groups != outer; inner = np.full((n, 3), np.nan)
        for held_group in sorted(np.unique(groups[inside])):
            train = inside & (groups != held_group); held = inside & (groups == held_group)
            inner[held] = fit_score(data, train, held)
        scores = fit_score(data, inside, ~inside)
        for name, config in configs.items():
            thresholds = [(idx, select_threshold(y[inside], inner[inside, idx], groups[inside], limit=cap))
                          for idx, cap in config]
            flag = np.zeros((~inside).sum(), dtype=bool)
            for idx, threshold in thresholds:
                flag |= scores[:, idx] >= threshold
            predictions[name][~inside] = flag
            folds[name].append({'capture': outer, 'thresholds': thresholds})
        print('held out', outer, flush=True)
    paths = [__file__, 'research/benign_tail_detector.py', 'research/xgb_anomaly_detector.py',
             'research/group_loss_xgboost.py', 'research/evaluate_robust_forest.py', 'research/anomaly_triage.py']
    report = {'scope': 'Post-hoc after inspecting HOIC labels and features; no independent test. Nested thresholds exclude outer labels but data and design were previously examined.',
              'input_sha256': file_hash(source), 'code_sha256': {str(p): file_hash(p) for p in paths},
              'limitations': 'Class-stratified sample, one seed, capture/attack confounding, empirical caps do not guarantee outer FPR. Tail rank is not a probability.', 'models': {}}
    for name, pred in predictions.items():
        subtypes = []
        for (capture, label), frame in data.groupby(['capture', 'Label'], sort=True):
            idx = frame.index.to_numpy()
            subtypes.append({'capture': capture, 'label': label, 'rows': len(idx), 'flagged': int(pred[idx].sum())})
        report['models'][name] = {'config': configs[name], 'metrics': metrics(y, pred.astype(float), groups, 0., threshold=.5),
                                  'folds': folds[name], 'subtypes': subtypes}
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__':
    main()
