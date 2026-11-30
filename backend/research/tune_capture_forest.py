"""Development-only capture-forest comparison and threshold selection.

The fixed grid uses only previously examined train/validation captures.
Do not report these results as final external-test performance.
"""
import argparse
import json
from pathlib import Path
import time
import joblib
import numpy as np
from sklearn.impute import SimpleImputer
from research.capture_forest import CaptureForest
from research.training_experiment import FEATURES, load_prepared, metrics

SEEDS = [42, 73, 101]
THRESHOLDS = np.linspace(.1, .9, 17)
FALSE_POSITIVE_LIMIT = .05
CONFIGURATIONS = [
    {'name':'pooled_d5', 'max_depth':5, 'variance_penalty':0., 'support_penalty':0.},
    {'name':'aware_d5', 'max_depth':5, 'variance_penalty':.5, 'support_penalty':.02},
    {'name':'pooled_d8', 'max_depth':8, 'variance_penalty':0., 'support_penalty':0.},
    {'name':'aware_d8', 'max_depth':8, 'variance_penalty':.5, 'support_penalty':.02},
    {'name':'aware_d8_low', 'max_depth':8, 'variance_penalty':.25, 'support_penalty':.02},
    {'name':'aware_d8_high', 'max_depth':8, 'variance_penalty':1., 'support_penalty':.02},
]


def choose_threshold(y, probabilities, groups):
    """Choose highest macro-F1 under a pooled validation FPR cap, ties: higher threshold."""
    candidates = []
    for threshold in THRESHOLDS:
        scored = metrics(y, probabilities, groups, 0., threshold=threshold)
        candidates.append({'threshold':float(threshold), 'macro_f1':scored['macro_f1'],
                           'false_positive_rate':scored['false_positive_rate']})
    feasible = [x for x in candidates if x['false_positive_rate'] is not None and x['false_positive_rate'] <= FALSE_POSITIVE_LIMIT]
    if not feasible:
        return None, candidates
    best = max(feasible, key=lambda x:(x['macro_f1'], x['threshold']))
    return best['threshold'], candidates


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data',default='research/runs/cse_exploratory')
    parser.add_argument('--output',default='research/runs/capture_forest_tuning')
    args=parser.parse_args();source=Path(args.data);out=Path(args.output)
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty; choose another directory')
    out.mkdir(parents=True,exist_ok=True)
    train=load_prepared(source,'train');val=load_prepared(source,'validation')
    imputer=SimpleImputer(strategy='median',keep_empty_features=True)
    x=imputer.fit_transform(train[FEATURES]);xv=imputer.transform(val[FEATURES])
    records=[]
    for config in CONFIGURATIONS:
        predictions=[];durations=[];split_counts=[];models=[]
        for seed in SEEDS:
            print('Training',config['name'],'seed',seed,flush=True)
            params={k:v for k,v in config.items() if k != 'name'}
            model=CaptureForest(trees=12,seed=seed,**params)
            start=time.perf_counter();model.fit(x,train.target,train.capture);durations.append(time.perf_counter()-start)
            predictions.append(model.predict_proba(xv)[:,1]);models.append(model)
            split_counts.append({'all':model.split_count_, 'supported':model.supported_split_count_})
        # This is an ensemble of three independently seeded forests; threshold and
        # architecture are selected on the same validation set, so results are optimistic.
        p=np.mean(predictions,axis=0)
        threshold, threshold_grid=choose_threshold(val.target,p,val.capture)
        default=metrics(val.target,p,val.capture,0.)
        tuned=None if threshold is None else metrics(val.target,p,val.capture,0.,threshold=threshold)
        record={'configuration':config, 'seeds':SEEDS, 'training_seconds':durations, 'split_counts':split_counts,
                'default_threshold_metrics':default, 'selected_threshold':threshold,
                'validation_selected_threshold_metrics':tuned, 'threshold_grid':threshold_grid}
        records.append(record)
        joblib.dump({'imputer':imputer,'models':models,'features':FEATURES,
                     'threshold':threshold,'configuration':config},out/(config['name']+'.joblib'))
    feasible=[r for r in records if r['selected_threshold'] is not None]
    chosen=max(feasible,key=lambda r:(r['validation_selected_threshold_metrics']['macro_f1'],r['configuration']['name'])) if feasible else None
    result={'status':'development only, validation used for model and threshold selection; no test used',
            'selection_rule':'highest pooled validation macro-F1 with pooled false-positive rate <= 0.05',
            'note':'The ensemble contains three 12-tree forests, not a single 12-tree forest. Validation is repeatedly reused.',
            'selected':chosen['configuration']['name'] if chosen else None,
            'results':records}
    (out/'tuning_results.json').write_text(json.dumps(result,indent=2,allow_nan=False))
    print('Selected:',result['selected'],flush=True)

if __name__=='__main__':main()
