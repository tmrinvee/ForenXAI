"""Frozen exploratory external check using a uniform TII-SSRC-23 flow sample.

Source capture IDs are unavailable in the distributed CSV. This is one dataset,
not an independent-capture test. Do not retune after inspecting its results.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import zipfile
import joblib
import numpy as np
import pandas as pd
from research.training_experiment import FEATURES, file_hash, load_prepared
from research.review_budget import triage

# Explicit V3 names (training) -> V4 names (external). Similar names do not
# certify equal extraction logic, units, or labeling across CICFlowMeter builds.
ALIASES = {
 'Flow Duration':'Flow Duration','Tot Fwd Pkts':'Total Fwd Packet','Tot Bwd Pkts':'Total Bwd packets',
 'TotLen Fwd Pkts':'Total Length of Fwd Packet','TotLen Bwd Pkts':'Total Length of Bwd Packet',
 'Fwd Pkt Len Max':'Fwd Packet Length Max','Fwd Pkt Len Mean':'Fwd Packet Length Mean',
 'Bwd Pkt Len Max':'Bwd Packet Length Max','Bwd Pkt Len Mean':'Bwd Packet Length Mean',
 'Flow Byts/s':'Flow Bytes/s','Flow Pkts/s':'Flow Packets/s','Flow IAT Mean':'Flow IAT Mean',
 'Flow IAT Std':'Flow IAT Std','Fwd IAT Mean':'Fwd IAT Mean','Bwd IAT Mean':'Bwd IAT Mean',
 'Fwd Header Len':'Fwd Header Length','Bwd Header Len':'Bwd Header Length',
 'Pkt Len Mean':'Packet Length Mean','Pkt Len Std':'Packet Length Std',
 'SYN Flag Cnt':'SYN Flag Count','ACK Flag Cnt':'ACK Flag Count','RST Flag Cnt':'RST Flag Count',
 'Down/Up Ratio':'Down/Up Ratio'}
MODELS={'supervised':'research/runs/review_budget_development/supervised.joblib',
        'anomaly_fusion':'research/runs/review_budget_development/anomaly_fusion.joblib',
        'stratified':'research/runs/review_budget_development/stratified.joblib'}
ALLOWED={'Benign':0,'Malicious':1}


def freeze(args):
    out=Path(args.output)
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    if list(ALIASES)!=FEATURES:raise ValueError('Alias mapping does not preserve model feature order')
    out.mkdir(parents=True,exist_ok=True)
    protocol={'frozen_at_utc':datetime.now(timezone.utc).isoformat(),
       'purpose':'Single exploratory external-dataset check; no model or threshold tuning on TII.',
       'dataset_zip':str(Path(args.dataset).resolve()),'dataset_sha256':file_hash(args.dataset),
       'seed':20261119,'sample_size':args.sample_size,'sampling':'uniform random priority over all valid rows',
       'aliases_training_to_external':ALIASES,'allowed_label_mapping':ALLOWED,'include_all_traffic_types':True,
       'models':{name:{'path':str(Path(path).resolve()),'sha256':file_hash(path)} for name,path in MODELS.items()},
       'development_train_sha256':file_hash(Path(args.development)/'train.pkl'),
       'code_sha256':{Path(p).name:file_hash(p) for p in ['research/external_tii.py','research/review_budget.py',
          'research/anomaly_triage.py','research/predict_capture_forest.py','research/capture_forest.py']},
       'limitations':'Existing TII CSV has no verified capture grouping; feature semantic/unit equivalence is unverified. '
          'Uniform sample estimates flow-level performance, not independent-capture uncertainty. '
          'Only header and first example were inspected previously; thresholds were set on CSE development.'}
    (out/'protocol.json').write_text(json.dumps(protocol,indent=2))
    print('Frozen protocol:',out/'protocol.json',flush=True)


def sample_zip(path, n, seed):
    rng=np.random.default_rng(seed);sample=None;labels=Counter();types=Counter();total=0
    columns=list(ALIASES.values())+['Label','Traffic Type','Traffic Subtype']
    with zipfile.ZipFile(path) as archive:
        csvs=[x for x in archive.namelist() if x.lower().endswith('.csv') and not x.endswith('/')]
        if len(csvs)!=1:raise ValueError('Expected exactly one CSV in dataset archive')
        with archive.open(csvs[0]) as stream:
            for chunk in pd.read_csv(stream,usecols=columns,chunksize=50000,low_memory=False):
                chunk['Label']=chunk['Label'].astype(str).str.strip()
                unexpected=set(chunk['Label'].unique())-set(ALLOWED)
                if unexpected:raise ValueError(f'Unknown TII labels: {sorted(unexpected)}')
                labels.update(chunk['Label'].value_counts().to_dict())
                types.update(chunk['Traffic Type'].fillna('<missing>').astype(str).value_counts().to_dict())
                total+=len(chunk)
                chunk['_priority']=rng.random(len(chunk))
                sample=pd.concat([sample,chunk],ignore_index=True) if sample is not None else chunk
                if len(sample)>n:sample=sample.nsmallest(n,'_priority')
    if sample is None or sample.empty:raise ValueError('Empty external dataset')
    sample=sample.sort_values('_priority').drop(columns='_priority').reset_index(drop=True)
    sample=sample.rename(columns={value:key for key,value in ALIASES.items()})
    for feature in FEATURES:sample[feature]=pd.to_numeric(sample[feature],errors='coerce')
    sample[FEATURES]=sample[FEATURES].replace([np.inf,-np.inf],np.nan)
    sample['target']=sample['Label'].map(ALLOWED).astype(int)
    return sample,{'population_rows':total,'population_labels':dict(labels),'population_traffic_types':dict(types),
                   'sample_labels':{str(k):int(v) for k,v in sample.Label.value_counts().items()}}


def binary_counts(truth, flagged):
    y=np.asarray(truth,dtype=int);p=np.asarray(flagged,dtype=bool)
    tn=int(np.sum((y==0)&~p));fp=int(np.sum((y==0)&p));fn=int(np.sum((y==1)&~p));tp=int(np.sum((y==1)&p))
    return {'confusion_matrix':[[tn,fp],[fn,tp]],'review_fraction':float(p.mean()),
       'attack_recall':tp/(tp+fn) if tp+fn else None,'false_positive_rate':fp/(fp+tn) if fp+tn else None,
       'precision':tp/(tp+fp) if tp+fp else None}


def evaluate(args):
    out=Path(args.output);report_path=out/'results.json'
    if report_path.exists():raise FileExistsError('External result already exists; do not rerun or tune against this sample')
    protocol=json.loads((out/'protocol.json').read_text())
    if file_hash(protocol['dataset_zip'])!=protocol['dataset_sha256']:raise ValueError('Dataset hash differs from frozen protocol')
    for path in protocol['models'].values():
        if file_hash(path['path'])!=path['sha256']:raise ValueError('Model artifact hash differs from frozen protocol')
    for path,digest in protocol['code_sha256'].items():
        if file_hash('research/'+path)!=digest:raise ValueError('Evaluation code differs from frozen protocol')
    if file_hash(Path(args.development)/'train.pkl')!=protocol['development_train_sha256']:raise ValueError('Development data changed')
    print('Sampling TII external dataset:',flush=True)
    sample,counts=sample_zip(protocol['dataset_zip'],protocol['sample_size'],protocol['seed'])
    train=load_prepared(Path(args.development),'train')
    # Feature-hash matches do not establish identity of original network flows.
    trainhash=set(pd.util.hash_pandas_object(train[FEATURES],index=False))
    overlap=int(pd.util.hash_pandas_object(sample[FEATURES],index=False).isin(trainhash).sum())
    feature_audit={}
    for col in FEATURES:
        values=sample[col]; valid=values.notna();training=train[col].dropna()
        feature_audit[col]={'nonfinite_or_missing_fraction':float((~valid).mean()),
            'outside_training_min_max_fraction':float(((values<training.min()) | (values>training.max())).mean()) if len(training) else None}
    reports={}
    for name,model in protocol['models'].items():
        artifact=joblib.load(model['path']);score,tier=triage(artifact,sample)
        by_type={}
        for label,group in sample.assign(_tier=tier).groupby('Traffic Type',dropna=False):
            by_type[str(label)]={'rows':len(group),'labels':{str(k):int(v) for k,v in group.Label.value_counts().items()},
                                'escalated_fraction':float((group._tier!='lower_priority').mean())}
        reports[name]={'all_escalated':binary_counts(sample.target,tier!='lower_priority'),
                       'high_priority':binary_counts(sample.target,tier=='high_priority'),
                       'traffic_types':by_type,
                       'thresholds':{'high_priority':artifact['threshold'],'review':artifact['review_threshold']}}
    result={'protocol':str((out/'protocol.json').resolve()),'sample_rows':len(sample),'counts':counts,
      'feature_audit':feature_audit,'feature_vector_matches_development_train':overlap,'models':reports,
      'interpretation':'A single mixed source dataset; no capture-level uncertainty. Feature equivalence and source labels need independent validation. Lower priority does not mean benign.'}
    report_path.write_text(json.dumps(result,indent=2,allow_nan=False))
    print('External report:',report_path,flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('stage',choices=['freeze','evaluate'])
    p.add_argument('--dataset',default='../datasets/TII-SSRC-23/data.csv.zip')
    p.add_argument('--development',default='research/runs/cse_exploratory')
    p.add_argument('--output',default='research/runs/tii_external_frozen')
    p.add_argument('--sample-size',type=int,default=30000)
    args=p.parse_args()
    if args.sample_size<=0:p.error('sample size must be positive')
    {'freeze':freeze,'evaluate':evaluate}[args.stage](args)
if __name__=='__main__':main()
