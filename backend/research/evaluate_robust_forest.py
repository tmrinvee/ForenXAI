"""Leave-one-capture-out comparison for the modified forest; development only."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from research.capture_forest import CaptureForest
from research.robust_capture_forest import RobustCaptureForest
from research.anomaly_triage import select_threshold
from research.training_experiment import FEATURES,file_hash,load_prepared,metrics

SEED=42
MODEL_CONFIGS={
 'prior_capture_aware':{'kind':'prior'},
 'balanced_bootstrap_only':{'kind':'robust','margin_weight':0.,'variance_penalty':0.,'support_penalty':0.},
 'balanced_margin_only':{'kind':'robust','margin_weight':.1,'variance_penalty':0.,'support_penalty':0.},
 'balanced_variance_only':{'kind':'robust','margin_weight':0.,'variance_penalty':.25,'support_penalty':.02},
 'balanced_capture_margin':{'kind':'robust','margin_weight':.1,'variance_penalty':.25,'support_penalty':.02}}


def development_subset(data,limit=500,seed=SEED):
    """Cap each observed capture/original-label stratum without using validation."""
    rng=np.random.default_rng(seed);indices=[]
    for _,group in data.groupby(['capture','Label'],sort=True):
        indices.extend(rng.choice(group.index.to_numpy(),size=min(limit,len(group)),replace=False))
    return data.loc[indices].reset_index(drop=True)


def make(name,seed=SEED):
    config=MODEL_CONFIGS[name]
    if config['kind']=='prior':return CaptureForest(trees=8,seed=seed)
    return RobustCaptureForest(trees=8,seed=seed,margin_weight=config['margin_weight'],
        variance_penalty=config['variance_penalty'],support_penalty=config['support_penalty'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='research/runs/stratified_development/train_sample.pkl')
    p.add_argument('--validation-dir',default='research/runs/cse_exploratory')
    p.add_argument('--output',default='research/runs/robust_forest_development')
    p.add_argument('--only',nargs='+',choices=list(MODEL_CONFIGS),default=None)
    a=p.parse_args();out=Path(a.output);path=Path(a.data);val_path=Path(a.validation_dir)/'validation.pkl'
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    protocol={'frozen_at_utc':datetime.now(timezone.utc).isoformat(),'scope':'Development only; five source captures and a previously examined CSE validation set.',
       'input_sha256':file_hash(path),'validation_sha256':file_hash(val_path),'seed':SEED,
       'subset':'Up to 500 per original label per capture, sampled from stratified training data.',
       'validation':'Leave one capture out; impute only from other captures. Threshold selected from concatenated out-of-fold predictions; FPR <= 5% in each represented capture.',
       'comparison':{k:v for k,v in MODEL_CONFIGS.items() if a.only is None or k in a.only},'trees':8,'threshold_grid':'All unique out-of-fold scores',
       'limitations':'Development labels sampled by class, source days not independently verified, sample FPR is not a guarantee, external datasets already examined, no new untouched external test.',
       'code_sha256':{Path(p).name:file_hash(p) for p in ['research/evaluate_robust_forest.py','research/robust_capture_forest.py',
                         'research/capture_forest.py','research/anomaly_triage.py','research/training_experiment.py']}}
    (out/'protocol.json').write_text(json.dumps(protocol,indent=2))
    full=pd.read_pickle(path).reset_index(drop=True);train=development_subset(full)
    val=load_prepared(Path(a.validation_dir),'validation');groups=train.capture.to_numpy();labels=train.target.to_numpy()
    results={}
    for name in (a.only or MODEL_CONFIGS):
        oof=np.full(len(train),np.nan);fold_reports=[]
        for held in sorted(np.unique(groups)):
            print(name,'held out',held,flush=True)
            inside=groups!=held;outside=~inside
            imputer=SimpleImputer(strategy='median',keep_empty_features=True)
            x=imputer.fit_transform(train.loc[inside,FEATURES]);xt=imputer.transform(train.loc[outside,FEATURES])
            model=make(name);started=time.perf_counter();model.fit(x,labels[inside],groups[inside]);seconds=time.perf_counter()-started
            oof[outside]=model.predict_proba(xt)[:,1]
            fold_reports.append({'held_out':held,'train_rows':int(inside.sum()),'validation_rows':int(outside.sum()),
                'train_seconds':seconds,'splits':model.split_count_,'supported_splits':model.supported_split_count_})
        if not np.isfinite(oof).all():raise RuntimeError('Incomplete out-of-fold predictions')
        threshold=select_threshold(labels,oof,groups,limit=.05)
        if threshold is None:raise RuntimeError('No threshold satisfies out-of-fold FPR cap')
        oof_metrics=metrics(labels,oof,groups,0.,threshold=threshold)
        imp=SimpleImputer(strategy='median',keep_empty_features=True)
        x=imp.fit_transform(train[FEATURES]);xv=imp.transform(val[FEATURES]);model=make(name)
        start=time.perf_counter();model.fit(x,labels,groups);training_seconds=time.perf_counter()-start
        start=time.perf_counter();prob=model.predict_proba(xv)[:,1];inference_seconds=time.perf_counter()-start
        dev_metrics=metrics(val.target,prob,val.capture,inference_seconds,threshold=threshold)
        artifact={'imputer':imp,'models':[model],'features':FEATURES,'threshold':threshold,
                  'limits':'Development model, class-stratified data and OOF threshold; scores are not calibrated; not for operational use.'}
        joblib.dump(artifact,out/(name+'.joblib'))
        results[name]={'threshold_from_out_of_fold':threshold,'oof_metrics':oof_metrics,'folds':fold_reports,
                       'final_training_seconds':training_seconds,'development_validation':dev_metrics,
                       'artifact_sha256':file_hash(out/(name+'.joblib'))}
    report={'scope':'Development only; neither validation set nor capture grouping establishes independent generalization.',
            'train_rows':len(train),'counts':{str(k):int(v) for k,v in train.groupby(['capture','Label']).size().items()},
            'results':results,'selection_note':'Threshold uses same OOF labels for threshold selection and reporting; optimistic. No model is deployed.'}
    (out/'results.json').write_text(json.dumps(report,indent=2,allow_nan=False));print('Saved:',out,flush=True)
if __name__=='__main__':main()
