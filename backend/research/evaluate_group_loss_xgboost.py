"""Nested-capture development comparison for the experimental XGBoost objective."""
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from xgboost import XGBClassifier

from research.anomaly_triage import select_threshold
from research.evaluate_robust_forest import development_subset
from research.group_loss_xgboost import GroupLossXGBoost
from research.training_experiment import FEATURES, file_hash, metrics


def model_for(name):
    if name == 'standard_xgboost':
        return XGBClassifier(n_estimators=40, max_depth=4, learning_rate=.1, random_state=42,
                             n_jobs=1, tree_method='hist', objective='binary:logistic', base_score=.5)
    if name == 'equal_capture_class':
        return GroupLossXGBoost(rounds=40, beta=0.)
    if name == 'adaptive_capture_class':
        return GroupLossXGBoost(rounds=40, beta=2.)
    raise ValueError(name)


def fit_model(name, x, y, groups):
    model = model_for(name)
    if name == 'standard_xgboost':
        model.fit(x, y)
    else:
        model.fit(x, y, groups)
    return model


def fit_predict(data, fit, test, name):
    imp = SimpleImputer(strategy='median', keep_empty_features=True)
    x = imp.fit_transform(data.loc[fit, FEATURES]); xt = imp.transform(data.loc[test, FEATURES])
    model = fit_model(name, x, data.loc[fit, 'target'], data.loc[fit, 'capture'])
    return model.predict_proba(xt)[:, 1]


def main():
    source = Path('research/runs/stratified_development/train_sample.pkl')
    out = Path('research/runs/group_loss_xgboost_development')
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output directory must be empty')
    out.mkdir(parents=True, exist_ok=True)
    data = development_subset(pd.read_pickle(source).reset_index(drop=True))
    y = data.target.to_numpy(); groups = data.capture.to_numpy()
    paths = [__file__, 'research/group_loss_xgboost.py', 'research/evaluate_robust_forest.py',
             'research/anomaly_triage.py', 'research/training_experiment.py']
    report = {'scope': 'Post-hoc development only. Capture-held-out predictions; thresholds use inner OOF labels, never the outer capture. Previously examined dataset and model family; not an untouched final test.',
              'input_sha256': file_hash(source), 'code_sha256': {str(p): file_hash(p) for p in paths},
              'rows': len(data), 'trees': 40, 'seed': 42,
              'limitations': 'One seed, stratified sample, attack labels confounded with capture day; group-weighted scores not calibrated. Empirical per-group FPR constraint does not guarantee new-capture FPR.',
              'models': {}}
    for name in ('standard_xgboost', 'equal_capture_class', 'adaptive_capture_class'):
        predictions = np.zeros(len(data), dtype=int); oof = np.full(len(data), np.nan); folds = []
        for outer in sorted(np.unique(groups)):
            started = time.perf_counter(); inside = groups != outer; inner_scores = np.full(len(data), np.nan)
            for inner in sorted(np.unique(groups[inside])):
                train = inside & (groups != inner); held = inside & (groups == inner)
                inner_scores[held] = fit_predict(data, train, held, name)
            threshold = select_threshold(y[inside], inner_scores[inside], groups[inside], limit=.05)
            oof[~inside] = fit_predict(data, inside, ~inside, name)
            predictions[~inside] = oof[~inside] >= threshold
            folds.append({'capture': outer, 'threshold': threshold, 'rows': int((~inside).sum()),
                          'elapsed_seconds': time.perf_counter()-started})
            print(name, outer, flush=True)
        subtypes = []
        for (capture, label), frame in data.groupby(['capture', 'Label'], sort=True):
            idx = frame.index.to_numpy()
            subtypes.append({'capture': capture, 'source_label': label, 'rows': len(idx),
                             'flagged': int(predictions[idx].sum())})
        # Create an experimental full-data artifact; this threshold is fit on all
        # development OOF scores and must not be reported as independent testing.
        final_threshold = select_threshold(y, oof, groups, limit=.05)
        imp = SimpleImputer(strategy='median', keep_empty_features=True)
        x = imp.fit_transform(data[FEATURES]); model = fit_model(name, x, y, groups)
        artifact_path = out/(name+'.joblib')
        joblib.dump({'imputer': imp, 'models': [model], 'features': FEATURES, 'threshold': final_threshold,
                     'limits': 'Development binary model; threshold selected using development labels. Not operational, calibrated, multiclass, or independently tested.'}, artifact_path)
        report['models'][name] = {'outer_metrics': metrics(y, predictions.astype(float), groups, 0., threshold=.5),
                                  'folds': folds, 'subtypes': subtypes,
                                  'artifact_threshold_from_all_development_oof': final_threshold,
                                  'artifact_sha256': file_hash(artifact_path)}
        if name != 'standard_xgboost':
            report['models'][name]['final_training_groups'] = [
                {'capture': group, 'class': cls, 'loss': loss, 'weight': weight}
                for (group, cls), loss, weight in zip(model.groups_, model.final_group_losses_, model.final_group_weights_)]
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__':
    main()
