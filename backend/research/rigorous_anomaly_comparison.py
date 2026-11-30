"""Post-hoc multi-seed nested detection and anomaly calibration comparison."""
import json
import time
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer

from research.anomaly_triage import rank_score
from research.evaluate_robust_forest import development_subset
from research.group_loss_xgboost import GroupLossXGBoost
from research.rigorous_group_comparison import choose_threshold
from research.training_experiment import FEATURES,file_hash,metrics

SEEDS=(11,42,73)


def fit_scores(data,fit,held,seed):
    imp=SimpleImputer(strategy='median',keep_empty_features=True)
    x=imp.fit_transform(data.loc[fit,FEATURES]);xt=imp.transform(data.loc[held,FEATURES]);y=data.loc[fit,'target'].to_numpy()
    model=GroupLossXGBoost(rounds=40,beta=2.,seed=seed).fit(x,y,data.loc[fit,'capture'])
    benign=x[y==0]; rng=np.random.default_rng(seed);order=rng.permutation(len(benign)); split=max(2,int(.75*len(order)))
    if split>=len(order):raise ValueError('Insufficient benign rows for reference split')
    iso=IsolationForest(n_estimators=128,max_samples=min(512,len(benign)),random_state=seed,n_jobs=1).fit(benign)
    hold=IsolationForest(n_estimators=128,max_samples=min(512,split),random_state=seed,n_jobs=1).fit(benign[order[:split]])
    score=model.predict_proba(xt)[:,1]
    in_sample=rank_score(np.sort(-iso.score_samples(benign)),-iso.score_samples(xt))
    split_rank=rank_score(np.sort(-hold.score_samples(benign[order[split:]])),-hold.score_samples(xt))
    return np.column_stack([score,in_sample,split_rank])


def main():
    source=Path('research/runs/stratified_development/train_sample.pkl');out=Path('research/runs/rigorous_anomaly_development')
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    data=development_subset(pd.read_pickle(source).reset_index(drop=True));y=data.target.to_numpy();groups=data.capture.to_numpy();n=len(data)
    configs={'supervised':((0,.05),),'anomaly_in_sample':((1,.05),),'anomaly_holdout_reference':((2,.05),),
             'union_in_sample':((0,.025),(1,.025)),'union_holdout_reference':((0,.025),(2,.025))}
    paths=[__file__,'research/group_loss_xgboost.py','research/anomaly_triage.py','research/evaluate_robust_forest.py','research/rigorous_group_comparison.py']
    report={'scope':'Post-hoc multi-seed development; no unseen external final test. Each outer capture excluded from fitting and threshold choice.',
            'input_sha256':file_hash(source),'code_sha256':{str(p):file_hash(p) for p in paths},'seeds':SEEDS,
            'limits':'Holdout reference samples are row-split within the training captures, not independent sessions. Ranks are not calibrated probabilities or guaranteed conformal coverage. Single stratified subset; capture/attack label confounded.', 'models':{k:{'runs':[]} for k in configs}}
    for seed in SEEDS:
        pred={name:np.zeros(n,dtype=int) for name in configs};folds={name:[] for name in configs}
        for outer in sorted(np.unique(groups)):
            inside=groups!=outer;inner=np.full((n,3),np.nan)
            for day in sorted(np.unique(groups[inside])):
                train=inside&(groups!=day); held=inside&(groups==day);inner[held]=fit_scores(data,train,held,seed)
            start=time.perf_counter();score=fit_scores(data,inside,~inside,seed);seconds=time.perf_counter()-start
            for name,config in configs.items():
                thresholds=[(idx,choose_threshold(y[inside],inner[inside,idx],groups[inside],cap)) for idx,cap in config]
                flag=np.zeros((~inside).sum(),bool)
                for idx,t in thresholds:flag |= score[:,idx]>=t
                pred[name][~inside]=flag;folds[name].append({'capture':outer,'thresholds':thresholds,'fit_and_predict_seconds':seconds})
        for name in configs:
            m=metrics(y,pred[name].astype(float),groups,0.,threshold=.5)
            subtype=[]
            for (capture,label),frame in data.groupby(['capture','Label'],sort=True):
                idx=frame.index.to_numpy();subtype.append({'capture':capture,'label':label,'rows':len(idx),'flagged':int(pred[name][idx].sum())})
            report['models'][name]['runs'].append({'seed':seed,'metrics':m,'folds':folds[name],'subtypes':subtype})
        print('seed',seed,flush=True)
    for obj in report['models'].values():
        obj['seed_summary']={}
        for key in ('attack_recall','false_positive_rate','macro_f1','worst_capture_class_recall'):
            vals=np.array([r['metrics'][key] for r in obj['runs']]);obj['seed_summary'][key]={'mean':float(vals.mean()),'std_sample':float(vals.std(ddof=1))}
    (out/'results.json').write_text(json.dumps(report,indent=2,allow_nan=False));print('Saved',out,flush=True)


if __name__=='__main__':main()
