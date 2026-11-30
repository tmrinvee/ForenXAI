"""Exploratory five-model diagnostic; labels and within-capture splits are NOT validated.

Run from backend. Never interpret these outputs as independent test performance.
Candidate labels, PCAP linkage, extractor behavior and capture/session independence
remain unverified. This script intentionally does not use the gated study runner.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import platform
import sys
import time
from pathlib import Path

os.environ.setdefault('OMP_NUM_THREADS', '1')
os.environ.setdefault('OPENBLAS_NUM_THREADS', '1')
os.environ.setdefault('MKL_NUM_THREADS', '1')
os.environ.setdefault('MPLBACKEND', 'Agg')

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
import torch
import xgboost
from research import multiclass_benchmark as bench

CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
NAMES = {'random_forest': 'Random Forest', 'xgboost': 'XGBoost', 'mlp': 'MLP',
         'cnn1d': 'CNN-1D', 'lstm': 'LSTM'}
WARNING = ('EXPLORATORY ONLY: unverified candidate labels; train, validation and test '
           'reuse captures; known extractor defects. Not an independent performance result.')


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024*1024), b''):
            h.update(block)
    return h.hexdigest()


def text_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2, allow_nan=False) + '\n')


def chart_title(ax, title):
    ax.set_title(title + '\nEXPLORATORY: unverified labels; shared captures', fontsize=11)


def save_chart(fig, target):
    fig.tight_layout()
    fig.savefig(str(target)+'.png', dpi=180, bbox_inches='tight')
    fig.savefig(str(target)+'.svg', bbox_inches='tight')
    plt.close(fig)


def plot_results(out, records, rank, selected, selected_modification):
    figures = out / 'figures'
    figures.mkdir()
    for split, number in [('validation','01'), ('test','02')]:
        fig, ax = plt.subplots(figsize=(9,5))
        names = [NAMES[n] for n in rank]
        values = [records[n+'__original'][split]['macro_f1_all_manifest_classes'] for n in rank]
        bars = ax.bar(names, values, color='#3466bf')
        for bar,v in zip(bars,values):
            ax.text(bar.get_x()+bar.get_width()/2, v+.013, f'{v:.3f}', ha='center', fontsize=9)
        ax.set_ylim(0,1.10)
        ax.set_ylabel('Macro-F1 (five classes)')
        chart_title(ax, split.title()+' agreement with candidate labels')
        save_chart(fig, figures / (number+'_'+split+'_baselines'))
    candidates = [key for key in records if not key.endswith('__original')]
    attempted_families = {records[key]['family'] for key in candidates}
    keys = []
    for family in rank[:2]:
        if family in attempted_families or family == rank[0]:
            keys.append(family+'__original')
            keys.extend(key for key in candidates if records[key]['family'] == family)
    if selected not in keys:
        keys.append(selected)
    fig, ax = plt.subplots(figsize=(max(8, 1.6*len(keys)), 5))
    labels = [NAMES[records[k]['family']]+'\n'+records[k]['weighting'].replace('_',' ') for k in keys]
    vals = [records[k]['validation']['macro_f1_all_manifest_classes'] for k in keys]
    bars = ax.bar(labels, vals, color=['#118856' if k == selected else '#3466bf' for k in keys])
    for bar,v in zip(bars,vals):
        ax.text(bar.get_x()+bar.get_width()/2, v+.013, f'{v:.3f}', ha='center', fontsize=9)
    ax.set_ylim(0,1.10); ax.set_ylabel('Validation macro-F1')
    chart_title(ax, 'Baseline and modification selection')
    save_chart(fig, figures / '03_selection_comparison')
    result = records[selected]['test']
    matrix = np.asarray(result['confusion_matrix'])
    fig,ax = plt.subplots(figsize=(8,7))
    image = ax.imshow(matrix, cmap='Blues')
    for i in range(len(CLASSES)):
        for j in range(len(CLASSES)):
            ax.text(j,i,str(matrix[i,j]),ha='center',va='center',
                    color='white' if matrix[i,j] > matrix.max()/2 else '#1a2433', fontsize=9)
    ax.set_xticks(range(len(CLASSES)), CLASSES, rotation=30, ha='right')
    ax.set_yticks(range(len(CLASSES)), CLASSES)
    ax.set_xlabel('Predicted class'); ax.set_ylabel('Candidate label')
    chart_title(ax,'Selected model: within-capture test')
    fig.colorbar(image, ax=ax, label='Rows')
    save_chart(fig, figures / '04_selected_confusion_matrix')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir',required=True)
    parser.add_argument('--output',required=True)
    parser.add_argument('--seed', type=int,default=42)
    parser.add_argument('--max-per-class', type=int,default=4000)
    parser.add_argument('--trees', type=int,default=32)
    parser.add_argument('--epochs', type=int,default=4)
    parser.add_argument('--batch-size', type=int,default=512)
    args=parser.parse_args()
    if min(args.max_per_class,args.trees,args.epochs,args.batch_size)<1:
        parser.error('sample cap and training parameters must be positive')
    data_dir=Path(args.data_dir); out=Path(args.output)
    if out.exists() and any(out.iterdir()):
        raise FileExistsError('Output must be a new or empty directory; do not overwrite earlier evidence.')
    meta_path=next((data_dir/x for x in ['candidate_metadata.json','metadata.json','manifest.json'] if (data_dir/x).exists()),None)
    if meta_path is None: raise FileNotFoundError('Expected candidate_metadata.json in data directory')
    meta=json.loads(meta_path.read_text()); features=meta['feature_order']
    if meta.get('status') != 'UNVERIFIED_EXPLORATORY_ONLY':
        raise ValueError('Expected explicit unverified exploratory candidate status')
    if meta.get('classes') != CLASSES:
        raise ValueError('Candidate class list does not match the five-class study taxonomy')
    if not features or len(features)!=len(set(features)): raise ValueError('Feature schema is missing or duplicated')
    blocked={'Label','CaptureID','FlowCSVRow','Flow ID','Src IP','Dst IP','Src Port','Dst Port','Timestamp','Protocol'}
    if blocked.intersection(features): raise ValueError('Identity or target in feature order')
    data_path=data_dir/'candidate_flows.csv'
    if meta.get('output_sha256') != sha256(data_path):
        raise ValueError('Candidate CSV SHA-256 does not match its metadata')
    frame=pd.read_csv(data_path, low_memory=False)
    for col in ['CaptureID','FlowCSVRow','Label']+features:
        if col not in frame: raise ValueError(f'Missing field {col}')
    if set(frame.Label) != set(CLASSES): raise ValueError('All and only the five target classes must be present')
    raw_count={c:int((frame.Label==c).sum()) for c in CLASSES}
    numeric=frame[features].apply(pd.to_numeric, errors='raise').replace([np.inf,-np.inf],np.nan)
    # Find cross-label conflicts over the entire supplied input, before subsampling.
    full_hashes=pd.util.hash_pandas_object(numeric,index=False).astype(str)
    labels_by_hash=pd.DataFrame({'hash':full_hashes,'label':frame.Label}).groupby('hash')['label'].nunique()
    conflicts=set(labels_by_hash[labels_by_hash>1].index)
    retained=~full_hashes.isin(conflicts)
    conflict_rows=int((~retained).sum())
    frame=frame.loc[retained].copy()
    # Sampling is performed before splitting, making the resulting class prevalence artificial.
    frame=(frame.groupby('Label',group_keys=False,sort=True)
           .apply(lambda df: df.sample(n=min(len(df),args.max_per_class),random_state=args.seed),include_groups=True)
           .reset_index(drop=True))
    numeric=frame[features].apply(pd.to_numeric, errors='raise').replace([np.inf,-np.inf],np.nan)
    # 64-bit feature hash: exact-identical feature rows must stay together. No claim about similar vectors.
    hashes=pd.util.hash_pandas_object(numeric,index=False).astype(str)
    groups=pd.DataFrame({'hash':hashes,'label':frame.Label}).drop_duplicates('hash').reset_index(drop=True)
    group_train, group_temp=train_test_split(groups,test_size=.4,random_state=args.seed,stratify=groups.label)
    group_val, group_test=train_test_split(group_temp,test_size=.5,random_state=args.seed,stratify=group_temp.label)
    group_ids={'train':set(group_train.hash),'validation':set(group_val.hash),'test':set(group_test.hash)}
    partitions={s:hashes.isin(ids).to_numpy() for s,ids in group_ids.items()}
    for split,mask in partitions.items():
        present=set(frame.loc[mask,'Label'])
        if present!=set(CLASSES): raise ValueError(f'{split} lacks classes: {set(CLASSES)-present}')
    out.mkdir(parents=True, exist_ok=True)
    assignment=frame[['CaptureID','FlowCSVRow','Label']].copy()
    assignment['feature_vector_hash64']=hashes
    assignment['split']=''
    for split,mask in partitions.items(): assignment.loc[mask,'split']=split
    assignment.to_csv(out/'split_assignments.csv',index=False)
    y=np.array([CLASSES.index(label) for label in frame.Label], dtype=np.int64)
    imp=SimpleImputer(strategy='median',keep_empty_features=True)
    scaler=StandardScaler()
    train_x=np.asarray(scaler.fit_transform(imp.fit_transform(numeric.loc[partitions['train']])),dtype=np.float32)
    matrices={'train':train_x}
    for split in ('validation','test'):
        matrices[split]=np.asarray(scaler.transform(imp.transform(numeric.loc[partitions[split]])),dtype=np.float32)
    joblib.dump({'imputer':imp,'scaler':scaler,'feature_order':features},out/'preprocessor.joblib')
    config={'trees':args.trees,'epochs':args.epochs,'batch_size':args.batch_size,'seed':args.seed,
            'features':features,'classes':CLASSES}
    records={}; models={}
    def fit(name,mode):
        key=name+'__'+mode
        print('Training',key,flush=True)
        model,seconds=bench.fit_model(name, matrices['train'],y[partitions['train']],mode,config,len(CLASSES))
        ext='.joblib' if name in ('random_forest','xgboost') else '.pt'
        model_file=key+ext
        bench.save_model(out/model_file,name,model)
        validation=bench.metrics(y[partitions['validation']],bench.predict(name,model,matrices['validation'],args.batch_size),CLASSES)
        records[key]={'family':name,'weighting':mode,'file':model_file,'sha256':sha256(out/model_file),
                      'training_seconds':seconds,'validation':validation}
        models[key]=model
    for name in bench.BASELINES: fit(name,'original')
    rank=sorted(bench.BASELINES,key=lambda n:(-records[n+'__original']['validation']['macro_f1_all_manifest_classes'],n))
    top=rank[0]; runner_up=rank[1]
    for mode in ('sqrt_balanced','balanced'): fit(top,mode)
    baseline_score=records[top+'__original']['validation']['macro_f1_all_manifest_classes']
    modifications=[top+'__sqrt_balanced',top+'__balanced']
    if not any(records[k]['validation']['macro_f1_all_manifest_classes'] > baseline_score for k in modifications):
        for mode in ('sqrt_balanced','balanced'): fit(runner_up,mode)
        modifications += [runner_up+'__sqrt_balanced',runner_up+'__balanced']
    selected=min([top+'__original']+modifications,
                 key=lambda k:(-records[k]['validation']['macro_f1_all_manifest_classes'],k))
    # Persist the selection before computing any within-capture test metric.
    frozen={'warning':WARNING,'selected':selected,'baseline_ranking':rank,
            'baseline_validation_macro_f1':baseline_score,'selection_metric':'validation macro-F1',
            'candidate_models':{key:{k:v for k,v in record.items() if k!='test'} for key,record in records.items()}}
    text_json(out/'selection_before_test.json',frozen)
    for key,record in records.items():
        record['test']=bench.metrics(y[partitions['test']],bench.predict(record['family'],models[key],matrices['test'],args.batch_size),CLASSES)
    coverage={s:{c:int(((frame.Label==c).to_numpy() & mask).sum()) for c in CLASSES} for s,mask in partitions.items()}
    captures={s:sorted(frame.loc[mask,'CaptureID'].unique().tolist()) for s,mask in partitions.items()}
    results={'warning':WARNING, 'purpose':'Five-model exploratory diagnostic of candidate labels, not a thesis performance study.',
             'input_file':str(data_path.resolve()),'input_sha256':sha256(data_path),
             'metadata_sha256':sha256(meta_path),'script_sha256':sha256(__file__),
             'benchmark_code_sha256':sha256(bench.__file__), 'preprocessor_sha256':sha256(out/'preprocessor.joblib'),
             'split_assignments_sha256':sha256(out/'split_assignments.csv'),
             'selection_before_test_sha256':sha256(out/'selection_before_test.json'),
             'split_method':'stratified random 60/20/20 by exact 64-bit numeric-feature-vector hash, not capture or session',
             'group_conflicting_label_rows_excluded':conflict_rows,
             'sample_cap_per_class':args.max_per_class,'candidate_data_note':'Input candidate builder removes all conflicting-label exact-feature duplicates and retains one same-label duplicate; class prevalence is altered before further sampling.',
             'full_candidate_class_counts':raw_count,
             'sampled_class_counts':{c:int((frame.Label==c).sum()) for c in CLASSES},
             'split_class_counts':coverage,'split_capture_ids':captures,
             'selection_rule':'Rank original models by validation macro-F1, try sqrt-balanced and balanced weightings of best; if neither exceeds the best original, try both on second best. Pick highest validation macro-F1 with alphabetical tie-break; test computed after selection.',
             'baseline_ranking':rank,'selected':selected,'configuration':config,'models':records,
             'versions':{'python':platform.python_version(),'numpy':np.__version__,'pandas':pd.__version__,
                         'scikit_learn':sklearn.__version__,'xgboost':xgboost.__version__,'torch':torch.__version__}}
    text_json(out/'metrics.json',results)
    rows=[]
    for key,r in records.items():
        row={'model':NAMES[r['family']],'variant':r['weighting'],'selected':key==selected,'training_seconds':r['training_seconds']}
        for split in ['validation','test']:
            for measure in ['accuracy','macro_f1_all_manifest_classes','weighted_f1','benign_as_attack_false_positive_rate','benign_support']:
                row[split+'_'+measure]=r[split][measure]
        rows.append(row)
    pd.DataFrame(rows).to_csv(out/'comparison.csv',index=False)
    plot_results(out,records,rank,selected,modifications)
    print('Saved',out,'selected',selected,flush=True)


if __name__=='__main__': main()
