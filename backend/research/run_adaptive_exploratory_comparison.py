"""One fixed exploratory comparison; inspected, capture-overlapping split is not validation."""
from __future__ import annotations
import argparse, hashlib, json, platform, time
from pathlib import Path
import joblib
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix
import xgboost as xgb
from research.adaptive_five_class_xgboost import CLASSES, train_adaptive

WARNING = ('EXPLORATORY ONLY: unverified candidate labels and extractor; every test row shares a capture '
           'with training; split previously inspected and class distribution sampled. Not independent performance.')
KEYS = ['CaptureID', 'FlowCSVRow', 'Label']

def digest(path):
    h = hashlib.sha256()
    with open(path,'rb') as f:
        for block in iter(lambda: f.read(1024*1024), b''): h.update(block)
    return h.hexdigest()

def metrics(y, pred):
    precision, recall, f1, support = precision_recall_fscore_support(y, pred, labels=np.arange(5), zero_division=0)
    benign = y == 0
    false_positive = int(np.sum(pred[benign] != 0))
    attack = y != 0
    return {'rows': len(y), 'accuracy': float(accuracy_score(y,pred)),
            'macro_precision': float(precision.mean()), 'macro_recall': float(recall.mean()), 'macro_f1': float(f1.mean()),
            'benign_false_positives': false_positive, 'benign_support': int(benign.sum()),
            'benign_fpr': float(false_positive / benign.sum()),
            'attacks_predicted_benign': int(np.sum(pred[attack] == 0)), 'attack_support': int(attack.sum()),
            'confusion_matrix': confusion_matrix(y,pred,labels=np.arange(5)).tolist(),
            'per_class': {c: {'precision':float(precision[i]), 'recall':float(recall[i]), 'f1':float(f1[i]), 'support':int(support[i])} for i,c in enumerate(CLASSES)}}

def main():
    p=argparse.ArgumentParser(); p.add_argument('--data-dir',required=True,type=Path); p.add_argument('--output',required=True,type=Path)
    a=p.parse_args(); out=a.output
    if out.exists(): raise FileExistsError('Use a new output folder; do not overwrite prior results')
    data=a.data_dir/'candidate_flows.csv'; metadata=a.data_dir/'candidate_metadata.json'; splits=a.data_dir/'model_results/split_assignments.csv'; prior=a.data_dir/'model_results/metrics.json'
    meta=json.loads(metadata.read_text()); prior_record=json.loads(prior.read_text()); features=meta['feature_order']
    if meta['status'] != 'UNVERIFIED_EXPLORATORY_ONLY' or meta['classes'] != list(CLASSES) or len(features)!=76 or len(set(features))!=76: raise ValueError('Unexpected feature or class metadata')
    if digest(data)!=meta['output_sha256'] or digest(splits)!=prior_record['split_assignments_sha256']: raise ValueError('Input hash mismatch')
    rows=pd.read_csv(data,low_memory=False); assignment=pd.read_csv(splits)
    if rows.duplicated(KEYS).any() or assignment.duplicated(KEYS).any(): raise ValueError('Duplicate row identities')
    frame=assignment.merge(rows,on=KEYS,how='left',validate='one_to_one',indicator=True)
    if (frame['_merge']!='both').any() or set(frame['split'])!={'train','validation','test'}: raise ValueError('Split/data mismatch')
    numeric=frame[features].apply(pd.to_numeric,errors='raise').replace([np.inf,-np.inf],np.nan)
    masks={s:(frame['split']==s).to_numpy() for s in ('train','validation','test')}
    imp=SimpleImputer(strategy='median',keep_empty_features=True); scaler=StandardScaler()
    xs={'train':np.asarray(scaler.fit_transform(imp.fit_transform(numeric.loc[masks['train']])),dtype=np.float32)}
    for s in ('validation','test'): xs[s]=np.asarray(scaler.transform(imp.transform(numeric.loc[masks[s]])),dtype=np.float32)
    labels=frame['Label'].map({c:i for i,c in enumerate(CLASSES)}).to_numpy(dtype=np.int64)
    train_y=labels[masks['train']]; train_groups=frame.loc[masks['train'],'CaptureID'].to_numpy()
    params={'objective':'multi:softprob','num_class':5,'tree_method':'hist','max_depth':5,'eta':.06,'seed':42,'nthread':1}
    results={}; models={}
    for name in ('standard','adaptive'):
        start=time.perf_counter()
        if name=='standard': model=xgb.train(params,xgb.DMatrix(xs['train'],label=train_y,nthread=1),num_boost_round=80)
        else: model=train_adaptive(xs['train'],train_y,train_groups,tau=1.0,benign_prior=1.0,rounds=80,max_depth=5,learning_rate=.06,seed=42,nthread=1)
        elapsed=time.perf_counter()-start; models[name]=model
        results[name]={'training_seconds':elapsed,'splits':{}}
        for split in ('validation','test'):
            start=time.perf_counter(); prediction=model.predict(xgb.DMatrix(xs[split],nthread=1)).argmax(axis=1); prediction_time=time.perf_counter()-start
            results[name]['splits'][split]=metrics(labels[masks[split]],prediction)
            results[name]['splits'][split]['prediction_seconds_including_dmatrix']=prediction_time
        print(name, json.dumps(results[name]),flush=True)
    out.mkdir(parents=True,exist_ok=False)
    for name,model in models.items(): model.save_model(out/(name+'.ubj'))
    joblib.dump({'imputer':imp,'scaler':scaler,'feature_order':features},out/'preprocessor.joblib')
    record={'warning':WARNING,'data_source':'TII-SSRC-23 candidate flows','classes':list(CLASSES),'parameters':params,'rounds':80,'adaptive':{'tau':1.0,'benign_prior':1.0,'groups':'capture ID and class'},'split_counts':{s:int(m.sum()) for s,m in masks.items()},'input_sha256':{str(path):digest(path) for path in [data,metadata,splits,prior,Path(__file__),Path(__file__).with_name('adaptive_five_class_xgboost.py')]},'versions':{'python':platform.python_version(),'xgboost':xgb.__version__,'numpy':np.__version__,'pandas':pd.__version__},'models':results}
    (out/'metrics.json').write_text(json.dumps(record,indent=2,allow_nan=False)+'\n')
    for split in ('validation','test'):
        fig,ax=plt.subplots(figsize=(10,5)); labels_to_show=['accuracy','macro_precision','macro_recall','macro_f1','benign_fpr']; pos=np.arange(len(labels_to_show)); width=.36
        for j,name in enumerate(('standard','adaptive')):
            vals=[results[name]['splits'][split][k] for k in labels_to_show]; bars=ax.bar(pos+(j-.5)*width,vals,width,label=name.title()); ax.bar_label(bars,fmt='%.3f',fontsize=8,padding=2)
        ax.set_xticks(pos,['Accuracy','Macro precision','Macro recall','Macro F1','Benign FPR']);ax.set_ylim(0,1.13);ax.legend();ax.set_title(split.title()+' — exploratory; shared captures and unverified labels');fig.tight_layout()
        for ext in ('png','svg'):fig.savefig(out/(split+'_comparison.'+ext),dpi=200)
        plt.close(fig)
    (out/'README.md').write_text('# Exploratory adaptive comparison\n\n'+WARNING+'\n\nStandard and adaptive used identical training rows, feature preprocessing, tree settings, seed and 80 rounds. The adaptive run used fixed tau=1 and benign_prior=1. Validation and test were previously inspected; no unseen-capture claim is possible. Models are research artifacts, not deployed application models. See metrics.json for class metrics and confusion matrices.\n')

if __name__=='__main__':main()
