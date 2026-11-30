"""Post-hoc nested-capture evaluation of a two-branch union detector."""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer

from research.anomaly_triage import select_threshold
from research.evaluate_robust_forest import development_subset
from research.evaluate_xgb_anomaly import fit_score
from research.training_experiment import FEATURES, file_hash, metrics
from research.xgb_anomaly_detector import XGBAnomalyDetector
from research.xgb_anomaly_union import XGBAnomalyUnion, union_decision


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--supervised-cap', type=float, default=.025)
    parser.add_argument('--anomaly-cap', type=float, default=.025)
    parser.add_argument('--output', default='research/runs/xgb_anomaly_union_diagnostic')
    args = parser.parse_args()
    if not (0 <= args.supervised_cap <= 1 and 0 <= args.anomaly_cap <= 1
            and args.supervised_cap + args.anomaly_cap <= 1):
        raise ValueError('Caps must be between 0 and 1 and sum to at most 1')
    source = Path('research/runs/stratified_development/train_sample.pkl')
    out = Path(args.output)
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output must be empty')
    out.mkdir(parents=True, exist_ok=True)
    data = development_subset(pd.read_pickle(source).reset_index(drop=True))
    y = data.target.to_numpy(); groups = data.capture.to_numpy(); n = len(data)
    decisions = np.zeros(n, dtype=int); supervised_oof = np.full(n, np.nan); anomaly_oof = np.full(n, np.nan)
    folds = []
    for outer in sorted(np.unique(groups)):
        inside = groups != outer; sup = np.full(n, np.nan); anomaly = np.full(n, np.nan)
        for inner in sorted(np.unique(groups[inside])):
            train = inside & (groups != inner); held = inside & (groups == inner)
            sup[held], anomaly[held] = fit_score(data, train, held)
        t_sup = select_threshold(y[inside], sup[inside], groups[inside], limit=args.supervised_cap)
        t_anom = select_threshold(y[inside], anomaly[inside], groups[inside], limit=args.anomaly_cap)
        supervised_oof[~inside], anomaly_oof[~inside] = fit_score(data, inside, ~inside)
        decisions[~inside] = union_decision(supervised_oof[~inside], anomaly_oof[~inside], t_sup, t_anom)
        inner_union = union_decision(sup[inside], anomaly[inside], t_sup, t_anom)
        inner_fpr = {group: float(np.mean(inner_union[(groups[inside] == group) & (y[inside] == 0)]))
                     for group in sorted(np.unique(groups[inside])) if np.any((groups[inside] == group) & (y[inside] == 0))}
        folds.append({'capture': outer, 'supervised_threshold': t_sup, 'anomaly_threshold': t_anom,
                      'inner_empirical_union_fpr': inner_fpr})
        print('held out', outer, flush=True)
    subtypes = []
    for (capture, label), frame in data.groupby(['capture', 'Label'], sort=True):
        idx = frame.index.to_numpy()
        subtypes.append({'capture': capture, 'label': label, 'rows': len(idx), 'flagged': int(decisions[idx].sum())})
    t_sup = select_threshold(y, supervised_oof, groups, limit=args.supervised_cap)
    t_anom = select_threshold(y, anomaly_oof, groups, limit=args.anomaly_cap)
    imp = SimpleImputer(strategy='median', keep_empty_features=True)
    x = imp.fit_transform(data[FEATURES]); detector = XGBAnomalyDetector(seed=42).fit(x, y, groups)
    union = XGBAnomalyUnion(detector, t_sup, t_anom)
    artifact = out/'union_detector.joblib'
    joblib.dump({'imputer': imp, 'models': [union], 'features': FEATURES, 'threshold': .5,
                 'limits': 'Binary decisions, not probabilities. Post-hoc development artifact. No independent validation; not an operational detector.'}, artifact)
    paths = [__file__, 'research/xgb_anomaly_union.py', 'research/evaluate_xgb_anomaly.py',
             'research/xgb_anomaly_detector.py', 'research/group_loss_xgboost.py', 'research/anomaly_triage.py']
    report = {'scope': 'Post-hoc development: union proposed after examining other scores. Inner thresholds exclude outer labels; not an untouched independent test.',
              'input_sha256': file_hash(source), 'code_sha256': {str(p): file_hash(p) for p in paths},
              'threshold_method': 'Maximize inner OOF macro-F1 per branch with separate FPR limits per inner capture; flag if either branch fires.',
              'supervised_fpr_cap': args.supervised_cap, 'anomaly_fpr_cap': args.anomaly_cap,
              'limitations': 'Empirical inner union cap follows from union bound, not a future FPR guarantee. One seed, class-stratified subset, attack/capture confounding, anomaly ranks are not probabilities.',
              'outer_metrics': metrics(y, decisions.astype(float), groups, 0., threshold=.5), 'folds': folds,
              'subtypes': subtypes, 'full_model_thresholds_from_all_development_oof': {'supervised': t_sup, 'anomaly': t_anom},
              'artifact_sha256': file_hash(artifact)}
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__':
    main()
