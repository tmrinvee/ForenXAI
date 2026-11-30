"""Frozen external HIKARI diagnostic on five tentatively compatible features.

Independent source, not an independent-capture evaluation. Feature semantics
remain unverified across extractors; no retraining on HIKARI is permitted.
"""
import argparse
from collections import Counter
from datetime import datetime,timezone
import json
from pathlib import Path
import time
import zipfile
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from research.capture_forest import CaptureForest
from research.irf_reference import IRFReference
from research.training_experiment import file_hash, load_prepared, metrics

# Tentative packet counts and TCP flag counts only; not proven equivalent.
MAPPING={'Tot Fwd Pkts':'fwd_pkts_tot','Tot Bwd Pkts':'bwd_pkts_tot',
         'SYN Flag Cnt':'flow_SYN_flag_count','ACK Flag Cnt':'flow_ACK_flag_count',
         'RST Flag Cnt':'flow_RST_flag_count'}
# Official dataset paper describes the first two categories as benign.
CATEGORIES={'benign':0,'background':0,'bruteforce':1,'bruteforcexml':1,
            'probing':1,'xmrigcccryptominer':1}


def fit_freeze(a):
    out=Path(a.output);source=Path(a.data)
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    train=load_prepared(source,'train');imp=SimpleImputer(strategy='median',keep_empty_features=True)
    x=imp.fit_transform(train[list(MAPPING)]); y=train.target.to_numpy();groups=train.capture.to_numpy()
    models={};timing={}
    for name in ('pooled','capture_aware','irf_approximation','sklearn_forest'):
        print('Fit',name,flush=True);models[name]=[];start=time.perf_counter()
        for seed in (42,73,101):
            if name=='pooled':m=CaptureForest(trees=12,variance_penalty=0,support_penalty=0,seed=seed)
            elif name=='capture_aware':m=CaptureForest(trees=12,variance_penalty=.5,support_penalty=.02,seed=seed)
            elif name=='irf_approximation':m=IRFReference(trees=12,penalty_weight=.001,seed=seed)
            else:m=RandomForestClassifier(n_estimators=12,max_depth=5,min_samples_leaf=20,n_jobs=1,random_state=seed)
            m.fit(x,y,groups) if name!='sklearn_forest' else m.fit(x,y)
            models[name].append(m)
        timing[name]=time.perf_counter()-start
        joblib.dump({'imputer':imp,'models':models[name],'features':list(MAPPING),'threshold':.5},out/(name+'.joblib'))
    protocol={'frozen_at_utc':datetime.now(timezone.utc).isoformat(),
      'scope':'Preselected five-feature CSE-to-HIKARI diagnostic; independent source, capture-level independence unverified.',
      'dataset':str(Path(a.dataset).resolve()),'dataset_sha256':file_hash(a.dataset),
      'train_sha256':file_hash(source/'train.pkl'),'features_training_to_hikari':MAPPING,'category_mapping':CATEGORIES,
      'threshold':.5,'seeds':[42,73,101],'training_seconds':timing,
      'irf_note':'Approximation; not author code or validated reproduction. Penalty .001 was explored on prior CSE development data.',
      'feature_warning':'Feature meanings, TCP direction, aggregation, exporter units and completeness are unverified between data sources.',
      'models':{n:file_hash(out/(n+'.joblib')) for n in models},
      'code':{Path(p).name:file_hash(p) for p in ['research/external_hikari.py','research/capture_forest.py','research/irf_reference.py','research/training_experiment.py']}}
    (out/'protocol.json').write_text(json.dumps(protocol,indent=2));print('Frozen:',out/'protocol.json',flush=True)


def evaluate(a):
    out=Path(a.output);result_path=out/'external_results.json'
    if result_path.exists():raise FileExistsError('External result already exists')
    protocol=json.loads((out/'protocol.json').read_text())
    if file_hash(protocol['dataset'])!=protocol['dataset_sha256']:raise ValueError('Dataset changed')
    for name,digest in protocol['models'].items():
        if file_hash(out/(name+'.joblib'))!=digest:raise ValueError('Model changed')
    for name,digest in protocol['code'].items():
        if file_hash('research/'+name)!=digest:raise ValueError('Code changed')
    if file_hash(Path(a.data)/'train.pkl')!=protocol['train_sha256']:raise ValueError('Training data changed')
    with zipfile.ZipFile(protocol['dataset']) as z:
        csvs=[s for s in z.namelist() if s.lower().endswith('.csv') and not s.endswith('/')]
        if len(csvs)!=1:raise ValueError('Expected one CSV in ZIP')
        with z.open(csvs[0]) as f:
            frame=pd.read_csv(f,usecols=list(MAPPING.values())+['traffic_category','Label'],low_memory=False)
    normalized=frame.traffic_category.astype(str).str.lower().str.replace(r'[^a-z0-9]','',regex=True)
    unknown=set(normalized.unique())-set(CATEGORIES)
    if unknown:raise ValueError('Unknown HIKARI traffic categories: '+str(sorted(unknown)))
    frame=frame.rename(columns={v:k for k,v in MAPPING.items()});features=list(MAPPING)
    for c in features:frame[c]=pd.to_numeric(frame[c],errors='coerce')
    frame[features]=frame[features].replace([np.inf,-np.inf],np.nan)
    y=normalized.map(CATEGORIES).to_numpy(dtype=int)
    groups=np.full(len(frame),'HIKARI-mixed',dtype=object)
    category_counts=Counter(frame.traffic_category.astype(str));numeric_labels=Counter(frame.Label.astype(str))
    reports={}
    for name in protocol['models']:
        print('Evaluate',name,flush=True);artifact=joblib.load(out/(name+'.joblib'));x=artifact['imputer'].transform(frame[features])
        start=time.perf_counter();scores=np.mean([m.predict_proba(x)[:,1] for m in artifact['models']],axis=0)
        score_report=metrics(y,scores,groups,time.perf_counter()-start,threshold=protocol['threshold'])
        categories={}
        for category in sorted(normalized.unique()):
            mask=normalized.to_numpy()==category
            categories[category]={'rows':int(mask.sum()),'attack_label':CATEGORIES[category],
                                  'predicted_attack_fraction':float((scores[mask]>=.5).mean())}
        reports[name]={'overall':score_report,'categories':categories}
    result={'scope':'One HIKARI dataset, no capture-level split. No confidence guarantee; feature equivalence not verified.',
            'rows':len(frame),'category_counts':dict(category_counts),'raw_numeric_label_counts':dict(numeric_labels),
            'missing_feature_fractions':{f:float(frame[f].isna().mean()) for f in features},'models':reports}
    result_path.write_text(json.dumps(result,indent=2,allow_nan=False));print('Saved:',result_path,flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('stage',choices=['fit-freeze','evaluate'])
    p.add_argument('--data',default='research/runs/cse_exploratory')
    p.add_argument('--dataset',default='../datasets/HIKARI-2021/ALLFLOWMETER_HIKARI2021.csv.zip')
    p.add_argument('--output',default='research/runs/hikari_five_feature_frozen')
    a=p.parse_args();{'fit-freeze':fit_freeze,'evaluate':evaluate}[a.stage](a)
if __name__=='__main__':main()
