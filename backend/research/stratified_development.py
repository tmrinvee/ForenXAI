"""Development-only experiment: preserve rare attack labels in training samples."""
import argparse
import hashlib
import json
from pathlib import Path
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from research.capture_forest import CaptureForest
from research.training_experiment import FEATURES, KNOWN_ATTACKS, sources, load_prepared, metrics, file_hash
from research.anomaly_triage import select_threshold


def stratified_day(path, seed, benign_cap=1500, attack_cap=1000):
    """Uniform random priority sample separately per original source label."""
    rng=np.random.default_rng(seed); reservoirs={}; counts={}
    for chunk in pd.read_csv(path,usecols=FEATURES+['Label'],chunksize=50000,low_memory=False):
        chunk['Label']=chunk['Label'].astype(str).str.strip()
        chunk=chunk[chunk['Label']!='Label'].copy()
        unknown=set(chunk.Label.unique())-KNOWN_ATTACKS-{'Benign'}
        if unknown:raise ValueError(f'Unknown labels in {path.name}: {sorted(unknown)}')
        chunk['_priority']=rng.random(len(chunk))
        for label,subset in chunk.groupby('Label',sort=True):
            counts[label]=counts.get(label,0)+len(subset)
            cap=benign_cap if label=='Benign' else attack_cap
            merged=pd.concat([reservoirs[label],subset],ignore_index=True) if label in reservoirs else subset
            reservoirs[label]=merged.nsmallest(cap,'_priority') if len(merged)>cap else merged
    if not reservoirs:raise ValueError(f'Empty input: {path}')
    frame=pd.concat(list(reservoirs.values()),ignore_index=True).drop(columns='_priority')
    for name in FEATURES:frame[name]=pd.to_numeric(frame[name],errors='coerce')
    frame[FEATURES]=frame[FEATURES].replace([np.inf,-np.inf],np.nan)
    frame['target']=(frame.Label!='Benign').astype(int)
    return frame, {'population':{k:int(v) for k,v in counts.items()},
                   'sample':{str(k):int(v) for k,v in frame.Label.value_counts().items()}}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='../datasets/CSE-CIC-IDS2018')
    p.add_argument('--prepared',default='research/runs/cse_exploratory')
    p.add_argument('--output',default='research/runs/stratified_development')
    a=p.parse_args();root=Path(a.data);out=Path(a.output)
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output directory must be empty')
    out.mkdir(parents=True,exist_ok=True)
    frames=[]; provenance={}
    for i,(day,path) in enumerate(sources(root,'train')):
        print('Sampling training capture:',day,flush=True)
        frame,counts=stratified_day(path,42+i);frame['capture']=day;frames.append(frame)
        counts['sha256']=file_hash(path);provenance[day]=counts
    train=pd.concat(frames,ignore_index=True);val=load_prepared(Path(a.prepared),'validation')
    train.to_pickle(out/'train_sample.pkl')
    imputer=SimpleImputer(strategy='median',keep_empty_features=True)
    x=imputer.fit_transform(train[FEATURES]);xv=imputer.transform(val[FEATURES])
    variants=[('pooled',0.,0.),('capture_aware',.5,.02)]
    reports=[]
    for name,var_pen,support_pen in variants:
        predictions=[];models=[];durations=[]
        for seed in (42,73,101):
            print('Training:',name,seed,flush=True)
            m=CaptureForest(trees=12,max_depth=5,seed=seed,variance_penalty=var_pen,support_penalty=support_pen)
            start=time.perf_counter();m.fit(x,train.target,train.capture);durations.append(time.perf_counter()-start)
            models.append(m);predictions.append(m.predict_proba(xv)[:,1])
        score=np.mean(predictions,axis=0)
        threshold=select_threshold(val.target,score,val.capture)
        eval_result=metrics(val.target,score,val.capture,0.,threshold=threshold)
        reports.append({'name':name,'threshold':threshold,'validation':eval_result,'training_seconds':durations})
        joblib.dump({'imputer':imputer,'models':models,'features':FEATURES,'threshold':threshold,
                     'configuration':{'name':name,'training_sampling':'original-label-stratified'}},out/(name+'.joblib'))
    best=max(reports,key=lambda r:r['validation']['macro_f1'])
    result={'scope':'Development only. Validation previously used for model development and threshold selection; no independent test evaluated.',
            'sampling':'Up to 1500 benign rows and 1000 per attack label per training capture; uniform random within each source label.',
            'selection_rule':'Highest macro-F1 with <= 5% FPR separately on each validation capture containing benign rows.',
            'validation_data_sha256':hashlib.sha256((Path(a.prepared)/'validation.pkl').read_bytes()).hexdigest(),
            'training_capture_counts':provenance,'train_rows':len(train),'reports':reports,'selected':best['name']}
    (out/'results.json').write_text(json.dumps(result,indent=2,allow_nan=False))
    print('Selected:',best['name'],flush=True)
if __name__=='__main__':main()
