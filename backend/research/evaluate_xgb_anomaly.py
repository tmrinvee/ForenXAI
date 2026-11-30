"""Post-hoc nested-capture diagnostic for supervised/anomaly score fusion."""
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer

from research.anomaly_triage import select_threshold
from research.case_review_budget import select_top_budget
from research.evaluate_robust_forest import development_subset
from research.training_experiment import FEATURES, file_hash, metrics
from research.xgb_anomaly_detector import XGBAnomalyDetector


WEIGHTS = (1., .75, .5, 0.)


def fit_score(data, train, held):
    imp = SimpleImputer(strategy='median', keep_empty_features=True)
    x = imp.fit_transform(data.loc[train, FEATURES]); xt = imp.transform(data.loc[held, FEATURES])
    detector = XGBAnomalyDetector(seed=42).fit(x, data.loc[train, 'target'], data.loc[train, 'capture'])
    return detector.score_components(xt)


def main():
    source = Path('research/runs/stratified_development/train_sample.pkl')
    out = Path('research/runs/xgb_anomaly_nested_diagnostic')
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output must be empty')
    out.mkdir(parents=True, exist_ok=True)
    data = development_subset(pd.read_pickle(source).reset_index(drop=True))
    y = data.target.to_numpy(); groups = data.capture.to_numpy()
    n = len(data)
    predictions = {w: np.zeros(n, dtype=int) for w in WEIGHTS}
    reviews = {w: np.zeros(n, dtype=int) for w in WEIGHTS}
    oof = {w: np.full(n, np.nan) for w in WEIGHTS}
    folds = {w: [] for w in WEIGHTS}
    for outer in sorted(np.unique(groups)):
        started = time.perf_counter(); inside = groups != outer
        inner_sup = np.full(n, np.nan); inner_anom = np.full(n, np.nan)
        for inner in sorted(np.unique(groups[inside])):
            train = inside & (groups != inner); held = inside & (groups == inner)
            inner_sup[held], inner_anom[held] = fit_score(data, train, held)
        sup, anom = fit_score(data, inside, ~inside)
        for weight in WEIGHTS:
            inner = weight*inner_sup[inside] + (1-weight)*inner_anom[inside]
            threshold = select_threshold(y[inside], inner, groups[inside], limit=.05)
            score = weight*sup + (1-weight)*anom
            oof[weight][~inside] = score
            predictions[weight][~inside] = score >= threshold
            # This is a per-complete-capture workload experiment, not detection.
            reviews[weight][~inside] = select_top_budget(score, .2)
            by_type = []
            outer_frame = data.loc[~inside]
            for label in sorted(outer_frame.Label.unique()):
                mask = outer_frame.Label.to_numpy() == label
                by_type.append({'label': label, 'rows': int(mask.sum()),
                                'score_median': float(np.median(score[mask])),
                                'score_max': float(np.max(score[mask])),
                                'flagged': int(np.sum(score[mask] >= threshold)),
                                'reviewed_top20': int(np.sum(select_top_budget(score, .2)[mask]))})
            folds[weight].append({'capture': outer, 'threshold': threshold, 'labels': by_type})
        print('held out', outer, 'seconds', round(time.perf_counter()-started, 1), flush=True)
    paths = [__file__, 'research/xgb_anomaly_detector.py', 'research/group_loss_xgboost.py',
             'research/evaluate_robust_forest.py', 'research/anomaly_triage.py', 'research/case_review_budget.py']
    report = {'scope': 'Post-hoc development diagnostic; weights and data examined after earlier results. Nested capture thresholds exclude outer labels, but this is not an untouched independent test.',
              'input_sha256': file_hash(source), 'code_sha256': {str(p): file_hash(p) for p in paths},
              'limitations': 'Anomaly rank uses in-sample benign training reference, not calibrated probability; case top-20% is a fixed capacity, not a false-positive or detection guarantee. Case-control sampling changes prevalence. One seed.',
              'models': {}}
    imp = SimpleImputer(strategy='median', keep_empty_features=True)
    x = imp.fit_transform(data[FEATURES]); model = XGBAnomalyDetector(seed=42).fit(x, y, groups)
    for weight in WEIGHTS:
        model.supervised_weight = weight
        threshold = select_threshold(y, oof[weight], groups, limit=.05)
        artifact_path = out/('fusion_'+str(weight)+'.joblib')
        joblib.dump({'imputer': imp, 'models': [model], 'features': FEATURES, 'threshold': threshold,
                     'limits': 'Post-hoc research only; fusion score not calibrated. Not independently validated or a replacement for the desktop classifier.'}, artifact_path)
        report['models'][str(weight)] = {
            'automatic_detection': metrics(y, predictions[weight].astype(float), groups, 0., threshold=.5),
            'top_20_percent_review': metrics(y, reviews[weight].astype(float), groups, 0., threshold=.5),
            'folds': folds[weight], 'artifact_threshold_from_development_oof': threshold,
            'artifact_sha256': file_hash(artifact_path)}
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__':
    main()
