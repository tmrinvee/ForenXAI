"""Post-hoc TII class-stratified diagnostic; not an untouched test."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import zipfile
import joblib
import numpy as np
import pandas as pd
from research.external_tii import ALIASES, ALLOWED, binary_counts
from research.training_experiment import FEATURES, file_hash
from research.review_budget import triage


def freeze(args):
    original=json.loads(Path(args.original_protocol).read_text());out=Path(args.output)
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    if file_hash(original['dataset_zip'])!=original['dataset_sha256']:raise ValueError('Dataset differs from original protocol')
    for name,ref in original['models'].items():
        if file_hash(ref['path'])!=ref['sha256']:raise ValueError(f'Model changed: {name}')
    out.mkdir(parents=True,exist_ok=True)
    protocol={'created_after_prior_external_results':True,'created_at_utc':datetime.now(timezone.utc).isoformat(),
              'dataset_zip':original['dataset_zip'],'dataset_sha256':original['dataset_sha256'],'models':original['models'],
              'model_thresholds':'Unchanged original frozen research artifacts',
              'benign_cap':10000,'malicious_cap':10000,'seed':20261120,
              'sampling':'uniform random priority separately by original binary label; all benign included if below cap',
              'aliases':ALIASES,'label_mapping':ALLOWED,'code_sha256':{Path(p).name:file_hash(p) for p in [
                  'research/external_tii_diagnostic.py','research/external_tii.py','research/review_budget.py',
                  'research/anomaly_triage.py','research/predict_capture_forest.py','research/capture_forest.py']},
              'limitations':'Post-hoc use of TII, class-stratified sample alters prevalence. One mixed dataset, not independent captures. '
                 'No confidence guarantee; cross-version feature semantic equivalence and label quality unverified.'}
    (out/'protocol.json').write_text(json.dumps(protocol,indent=2))
    print('Diagnostic protocol frozen:',out/'protocol.json',flush=True)


def stratified_sample(path, caps, seed):
    rng=np.random.default_rng(seed);reservoirs={};counts=Counter();types=Counter()
    columns=list(ALIASES.values())+['Label','Traffic Type','Traffic Subtype']
    with zipfile.ZipFile(path) as archive:
        csvs=[x for x in archive.namelist() if x.lower().endswith('.csv') and not x.endswith('/')]
        if len(csvs)!=1:raise ValueError('Expected exactly one CSV')
        with archive.open(csvs[0]) as f:
            for chunk in pd.read_csv(f,usecols=columns,chunksize=50000,low_memory=False):
                chunk['Label']=chunk['Label'].astype(str).str.strip()
                unknown=set(chunk.Label.unique())-set(ALLOWED)
                if unknown:raise ValueError(f'Unknown labels: {sorted(unknown)}')
                counts.update(chunk.Label.value_counts().to_dict())
                types.update(chunk['Traffic Type'].fillna('<missing>').astype(str).value_counts().to_dict())
                chunk['_priority']=rng.random(len(chunk))
                for label,subset in chunk.groupby('Label',sort=True):
                    merged=pd.concat([reservoirs[label],subset],ignore_index=True) if label in reservoirs else subset
                    reservoirs[label]=merged.nsmallest(caps[label],'_priority') if len(merged)>caps[label] else merged
    if set(reservoirs)!=set(ALLOWED):raise ValueError('Expected benign and malicious records')
    sample=pd.concat(list(reservoirs.values()),ignore_index=True).drop(columns='_priority')
    sample=sample.rename(columns={v:k for k,v in ALIASES.items()})
    for feature in FEATURES:sample[feature]=pd.to_numeric(sample[feature],errors='coerce')
    sample[FEATURES]=sample[FEATURES].replace([np.inf,-np.inf],np.nan)
    sample['target']=sample.Label.map(ALLOWED).astype(int)
    return sample,dict(counts),dict(types)


def evaluate(args):
    out=Path(args.output);target=out/'results.json'
    if target.exists():raise FileExistsError('Diagnostic results exist')
    proto=json.loads((out/'protocol.json').read_text())
    if file_hash(proto['dataset_zip'])!=proto['dataset_sha256']:raise ValueError('Dataset changed')
    for model in proto['models'].values():
        if file_hash(model['path'])!=model['sha256']:raise ValueError('Frozen model changed')
    for name,digest in proto['code_sha256'].items():
        if file_hash('research/'+name)!=digest:raise ValueError('Frozen code changed')
    print('Sampling all available benign TII flows and 10,000 malicious flows:',flush=True)
    sample,counts,types=stratified_sample(proto['dataset_zip'],{'Benign':proto['benign_cap'],'Malicious':proto['malicious_cap']},proto['seed'])
    reports={}
    for name,ref in proto['models'].items():
        artifact=joblib.load(ref['path']);score,tier=triage(artifact,sample)
        breakdown={}
        for kind,sub in sample.assign(_tier=tier).groupby('Traffic Type',dropna=False):
            breakdown[str(kind)]={'rows':len(sub),'labels':{str(k):int(v) for k,v in sub.Label.value_counts().items()},
                                  'escalated_fraction':float((sub._tier!='lower_priority').mean())}
        reports[name]={'all_escalated':binary_counts(sample.target,tier!='lower_priority'),
                       'high_priority':binary_counts(sample.target,tier=='high_priority'),'traffic_types':breakdown}
    output={'scope':'Post-hoc diagnostic on a class-stratified TII sample; TII was already observed. '
                    'Do not treat overall accuracy, precision, or review fraction as representative of natural prevalence.',
            'counts':counts,'traffic_types':types,'sample_counts':{str(k):int(v) for k,v in sample.Label.value_counts().items()},
            'models':reports,'limitations':proto['limitations']}
    target.write_text(json.dumps(output,indent=2,allow_nan=False));print('Saved diagnostic:',target,flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('stage',choices=['freeze','evaluate'])
    p.add_argument('--original-protocol',default='research/runs/tii_external_frozen/protocol.json')
    p.add_argument('--output',default='research/runs/tii_stratified_diagnostic')
    a=p.parse_args();{'freeze':freeze,'evaluate':evaluate}[a.stage](a)
if __name__=='__main__':main()
