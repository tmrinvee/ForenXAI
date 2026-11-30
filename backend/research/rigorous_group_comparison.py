"""Post-hoc multi-seed nested capture evaluation of five XGBoost objectives."""
import json
import resource
import time
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.special import expit
from sklearn.impute import SimpleImputer
import xgboost as xgb

from research.bounded_group_objective import bounded_group_objective
from research.evaluate_robust_forest import development_subset
from research.training_experiment import FEATURES, file_hash, metrics

SEEDS=(11,42,73)
NAMES=('standard','class_weighted','static_group','adaptive','bounded_adaptive')


def fit_predict(data, train, held, name, seed):
    imp=SimpleImputer(strategy='median',keep_empty_features=True)
    x=imp.fit_transform(data.loc[train,FEATURES]); xt=imp.transform(data.loc[held,FEATURES])
    y=data.loc[train,'target'].to_numpy(); captures=data.loc[train,'capture'].to_numpy()
    groups=[(str(g),int(label)) for g,label in zip(captures,y)]
    keys=sorted(set(groups)); lookup={k:i for i,k in enumerate(keys)}
    group_ids=np.array([lookup[k] for k in groups],dtype=int)
    group_counts=np.bincount(group_ids); class_counts=np.bincount(y,minlength=2)
    weights=None
    if name=='class_weighted': weights=len(y)/(2*class_counts[y])
    if name=='static_group': weights=len(y)/(len(keys)*group_counts[group_ids])
    matrix=xgb.DMatrix(x,label=y,weight=weights); test=xgb.DMatrix(xt)
    params={'objective':'binary:logistic','max_depth':4,'eta':.1,'seed':seed,'nthread':1,
            'tree_method':'hist','base_score':.5,'subsample':.8,'colsample_bytree':.8,
            'disable_default_eval_metric':1}
    callback=None
    if name in ('adaptive','bounded_adaptive'):
        mix=0. if name=='adaptive' else .25
        def callback(pred,dtrain):
            _,grad,hess,_,_=bounded_group_objective(pred,dtrain.get_label(),group_ids,beta=2.,floor_mix=mix)
            return grad,np.maximum(hess,1e-8)
    start=time.perf_counter(); model=xgb.train(params,matrix,num_boost_round=40,obj=callback); training=time.perf_counter()-start
    start=time.perf_counter(); score=expit(model.predict(test,output_margin=True)); inference=time.perf_counter()-start
    return score,training,inference


def choose_threshold(y,scores,groups,cap=.05):
    """Fixed 201 point grid, deterministic largest threshold on ties."""
    y=np.asarray(y); scores=np.asarray(scores); groups=np.asarray(groups)
    candidates=np.r_[np.linspace(0,1,201),np.nextafter(1.,np.inf)]; best=None
    for t in candidates:
        pred=scores>=t
        if any(pred[(groups==g)&(y==0)].mean()>cap for g in np.unique(groups) if np.any((groups==g)&(y==0))): continue
        tp=np.sum(pred & (y==1)); fp=np.sum(pred & (y==0)); fn=np.sum(~pred & (y==1)); tn=np.sum(~pred & (y==0))
        f1p=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else 0.
        f1n=2*tn/(2*tn+fp+fn) if 2*tn+fp+fn else 0.
        if best is None or (f1p+f1n,t)>best: best=(f1p+f1n,t)
    if best is None: raise RuntimeError('No feasible threshold')
    return float(best[1])


def main():
    source=Path('research/runs/stratified_development/train_sample.pkl'); out=Path('research/runs/rigorous_group_development')
    if out.exists() and any(out.iterdir()): raise FileExistsError('Output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    data=development_subset(pd.read_pickle(source).reset_index(drop=True)); y=data.target.to_numpy(); groups=data.capture.to_numpy()
    paths=[__file__,'research/bounded_group_objective.py','research/evaluate_robust_forest.py','research/training_experiment.py']
    result={'scope':'Post-hoc development only; same CSE samples and model family already inspected. Outer labels excluded from model training and thresholds, but not an untouched independent test.',
      'input_sha256':file_hash(source),'code_sha256':{str(p):file_hash(p) for p in paths},'seeds':SEEDS,
      'config':{'trees':40,'depth':4,'subsample':.8,'colsample':.8,'beta':2.,'floor_mix':.25,'threshold_grid':201,'inner_fpr_cap':.05},
      'limits':'Five source days, one stratified sample, labels and attack family confounded with day, selected feature overlaps, no independent test. Seeds vary algorithm randomness, not captures. Native peak RSS is process-wide high-water, not per model.', 'models':{}}
    for name in NAMES:
        runs=[]
        for seed in SEEDS:
            predicted=np.zeros(len(data),dtype=int);folds=[]
            for outer in sorted(np.unique(groups)):
                inside=groups!=outer;inner=np.full(len(data),np.nan)
                for day in sorted(np.unique(groups[inside])):
                    train=inside&(groups!=day); held=inside&(groups==day)
                    inner[held],_,_=fit_predict(data,train,held,name,seed)
                threshold=choose_threshold(y[inside],inner[inside],groups[inside])
                score,train_s,infer_s=fit_predict(data,inside,~inside,name,seed)
                predicted[~inside]=score>=threshold
                folds.append({'capture':outer,'threshold':threshold,'train_seconds':train_s,'inference_seconds':infer_s,'rows':int((~inside).sum())})
            m=metrics(y,predicted.astype(float),groups,0.,threshold=.5)
            subtypes=[]
            for (capture,label), frame in data.groupby(['capture','Label'],sort=True):
                idx=frame.index.to_numpy(); subtypes.append({'capture':capture,'label':label,'rows':len(idx),'flagged':int(predicted[idx].sum())})
            runs.append({'seed':seed,'metrics':m,'folds':folds,'subtypes':subtypes})
            print(name,'seed',seed,'recall',round(m['attack_recall'],4),'FPR',round(m['false_positive_rate'],4),flush=True)
        summary={}
        for key in ('attack_recall','false_positive_rate','macro_f1','worst_capture_class_recall'):
            values=np.array([r['metrics'][key] for r in runs]);summary[key]={'mean':float(values.mean()),'std_sample':float(values.std(ddof=1))}
        result['models'][name]={'runs':runs,'seed_summary':summary}
    result['process_peak_rss_platform_units']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    (out/'results.json').write_text(json.dumps(result,indent=2,allow_nan=False));print('Saved',out,flush=True)


if __name__=='__main__':main()
