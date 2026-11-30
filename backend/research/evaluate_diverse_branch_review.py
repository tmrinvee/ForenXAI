"""Post-hoc capture-level evaluation of separate detector review quotas."""
import json
from pathlib import Path

import numpy as np
import pandas as pd

from research.case_review_budget import select_top_budget
from research.diverse_branch_review import select_diverse_review
from research.evaluate_robust_forest import development_subset
from research.evaluate_xgb_anomaly import fit_score
from research.training_experiment import file_hash, metrics


def main():
    source = Path('research/runs/stratified_development/train_sample.pkl')
    out = Path('research/runs/diverse_review_posthoc')
    if out.exists() and any(out.iterdir()): raise FileExistsError('Output must be empty')
    out.mkdir(parents=True, exist_ok=True)
    data = development_subset(pd.read_pickle(source).reset_index(drop=True))
    y = data.target.to_numpy(); groups = data.capture.to_numpy(); n = len(data)
    selected = {name: np.zeros(n, dtype=int) for name in ('supervised_top20', 'anomaly_top20', 'split_10_10')}
    for outer in sorted(np.unique(groups)):
        sup, iso = fit_score(data, groups != outer, groups == outer)
        selected['supervised_top20'][groups == outer] = select_top_budget(sup, .2)
        selected['anomaly_top20'][groups == outer] = select_top_budget(iso, .2)
        _, _, result = select_diverse_review(sup, iso, .1, .1)
        selected['split_10_10'][groups == outer] = result
        print('held out', outer, flush=True)
    report = {'scope': 'Post-hoc review prioritization diagnostic, not automatic attack detection or independent evaluation.',
              'input_sha256': file_hash(source), 'code_sha256': {str(p): file_hash(p) for p in [__file__, 'research/diverse_branch_review.py', 'research/evaluate_xgb_anomaly.py', 'research/xgb_anomaly_detector.py', 'research/case_review_budget.py']},
              'limitations': 'Complete case assumed, 20% maximum; ties resolved by input row order; overlap can leave capacity unused. Stratified sample changes prevalence; one seed, unseen labels confounded with capture, no investigator study.', 'methods': {}}
    for name, pred in selected.items():
        subtypes = []
        for (capture, label), frame in data.groupby(['capture', 'Label'], sort=True):
            idx = frame.index.to_numpy()
            subtypes.append({'capture': capture, 'label': label, 'rows': len(idx), 'reviewed': int(pred[idx].sum())})
        report['methods'][name] = {'review_metrics': metrics(y, pred.astype(float), groups, 0., threshold=.5), 'subtypes': subtypes,
                                   'rows_selected': int(pred.sum())}
    (out/'results.json').write_text(json.dumps(report, indent=2, allow_nan=False))
    print('Saved', out, flush=True)


if __name__ == '__main__': main()
