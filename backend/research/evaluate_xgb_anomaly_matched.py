"""Post-hoc baselines with a 15% per-capture inner FPR budget."""
import json
from pathlib import Path

import numpy as np
import pandas as pd

from research.anomaly_triage import select_threshold
from research.evaluate_robust_forest import development_subset
from research.evaluate_xgb_anomaly import fit_score
from research.training_experiment import file_hash, metrics


def main():
    source = Path('research/runs/stratified_development/train_sample.pkl')
    out = Path('research/runs/xgb_anomaly_matched15_posthoc')
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output must be empty')
    out.mkdir(parents=True, exist_ok=True)
    data = development_subset(pd.read_pickle(source).reset_index(drop=True))
    y = data.target.to_numpy(); groups = data.capture.to_numpy(); n = len(data)
    predicted = {key: np.zeros(n, dtype=int) for key in ('supervised', 'anomaly')}
    folds = {key: [] for key in predicted}
    for outer in sorted(np.unique(groups)):
        inside = groups != outer; sup = np.full(n, np.nan); ano = np.full(n, np.nan)
        for inner in sorted(np.unique(groups[inside])):
            train = inside & (groups != inner); held = inside & (groups == inner)
            sup[held], ano[held] = fit_score(data, train, held)
        test_sup, test_ano = fit_score(data, inside, ~inside)
        for name, inner, test in [('supervised', sup, test_sup), ('anomaly', ano, test_ano)]:
            threshold = select_threshold(y[inside], inner[inside], groups[inside], limit=.15)
            predicted[name][~inside] = test >= threshold
            folds[name].append({'capture': outer, 'threshold': threshold})
        print('held out', outer, flush=True)
    report = {'scope': 'Post-hoc comparison after observing same development folds. Inner thresholds use <=15% FPR per capture. No independent final test.',
              'source_sha256': file_hash(source), 'code_sha256': {str(p): file_hash(p) for p in [__file__, 'research/evaluate_xgb_anomaly.py', 'research/xgb_anomaly_detector.py', 'research/group_loss_xgboost.py', 'research/anomaly_triage.py']}, 'models': {}}
    for name in predicted:
        subtypes = []
        for (capture, label), frame in data.groupby(['capture', 'Label'], sort=True):
            idx = frame.index.to_numpy()
            subtypes.append({'capture': capture, 'label': label, 'rows': len(idx), 'flagged': int(predicted[name][idx].sum())})
        report['models'][name] = {'metrics': metrics(y, predicted[name].astype(float), groups, 0., threshold=.5),
                                  'folds': folds[name], 'subtypes': subtypes}
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__':
    main()
