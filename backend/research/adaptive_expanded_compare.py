"""Exploratory comparison against installed expanded-data model; not independent."""
from __future__ import annotations
import argparse, json, time
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
from research.adaptive_five_class_xgboost import CLASSES, train_adaptive
from research.run_adaptive_exploratory_comparison import KEYS, WARNING, digest, metrics

# Development search, fixed before this run; all rows and evaluation captures were previously inspected.
CANDIDATES=[(3.0, benign, fraction) for benign in (0.1,0.25,1.0) for fraction in (0.05,0.15)]

def main():
    p=argparse.ArgumentParser();p.add_argument('--data-dir',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args()
    if a.output.exists():raise FileExistsError('Use a new output folder')
    data=a.data_dir/'candidate_flows.csv';meta=a.data_dir/'candidate_metadata.json';split=a.data_dir/'model_results/split_assignments.csv';prep_path=a.data_dir/'model_results/preprocessor.joblib';train_path=a.data_dir/'xgb_expanded/training_rows.csv';baseline_path=a.data_dir/'xgb_expanded/selected.joblib';run_path=a.data_dir/'xgb_expanded/metrics.json'
    m=json.loads(meta.read_text());run=json.loads(run_path.read_text()); features=m['feature_order']
    checks=[(data,m['output_sha256']),(train_path,run['training_rows_sha256']),(baseline_path,run['selected_model_sha256'])]
    old=json.loads((a.data_dir/'model_results/metrics.json').read_text());checks += [(split,old['split_assignments_sha256']),(prep_path,old['preprocessor_sha256'])]
    if m['status']!='UNVERIFIED_EXPLORATORY_ONLY' or m['classes']!=list(CLASSES) or len(features)!=76 or any(digest(p)!=h for p,h in checks):raise ValueError('Metadata or input hash mismatch')
    frame=pd.read_csv(data,low_memory=False);training=pd.read_csv(train_path);splits=pd.read_csv(split)
    if any(x.duplicated(KEYS).any() for x in [frame,training,splits]):raise ValueError('Duplicate flow identity')
    if not set(training[KEYS].itertuples(index=False,name=None)).isdisjoint(set(splits.loc[splits['split'].isin(['validation','test']),KEYS].itertuples(index=False,name=None))):raise ValueError('Holdout row in training')
    tr=training.merge(frame,on=KEYS,how='left',validate='one_to_one',indicator=True); val=splits.loc[splits['split']=='validation',KEYS].merge(frame,on=KEYS,how='left',validate='one_to_one',indicator=True)
    if (tr['_merge']!='both').any() or (val['_merge']!='both').any():raise ValueError('Missing flow')
    # These trusted local artifacts come from the previous exploratory run.
    prep=joblib.load(prep_path); base=joblib.load(baseline_path)
    if prep['feature_order']!=features:raise ValueError('Feature order mismatch')
    def transform(df):
        numeric=df[features].apply(pd.to_numeric,errors='raise').replace([np.inf,-np.inf],np.nan)
        return np.asarray(prep['scaler'].transform(prep['imputer'].transform(numeric)),dtype=np.float32)
    mapping={c:i for i,c in enumerate(CLASSES)}
    X=transform(tr); y=tr['Label'].map(mapping).to_numpy(dtype=np.int64);v=transform(val); vy=val['Label'].map(mapping).to_numpy(dtype=np.int64)
    vm=xgb.DMatrix(v,nthread=1); baseline_validation=metrics(vy,base.predict(v)); trials=[];selected=None
    a.output.mkdir(parents=True)
    for tau,benign,fraction in CANDIDATES:
        start=time.perf_counter();model=train_adaptive(X,y,tr['CaptureID'].to_numpy(),tau=tau,benign_prior=benign,adaptive_fraction=fraction,rounds=160,max_depth=5,learning_rate=.06,seed=42,nthread=1);duration=time.perf_counter()-start
        r=metrics(vy,model.predict(vm).argmax(axis=1));b=baseline_validation
        eligible=r['accuracy']>b['accuracy'] and r['macro_f1']>b['macro_f1'] and r['benign_false_positives']<=b['benign_false_positives'] and r['attacks_predicted_benign']<=b['attacks_predicted_benign']
        trials.append({'tau':tau,'benign_prior':benign,'adaptive_fraction':fraction,'seconds':duration,'eligible':eligible,'validation':r})
        print(f'tau={tau} benign={benign} fraction={fraction} acc={r["accuracy"]:.6f} macro_f1={r["macro_f1"]:.6f} benign_fp={r["benign_false_positives"]} missed_attacks={r["attacks_predicted_benign"]} eligible={eligible}',flush=True)
        if eligible and (selected is None or r['macro_f1']>selected[0]):selected=(r['macro_f1'],tau,benign,fraction,model)
    choice={'model':'adaptive','tau':selected[1],'benign_prior':selected[2],'adaptive_fraction':selected[3]} if selected else {'model':'existing expanded XGBoost'}
    decision={'warning':WARNING,'selection_rule':'Validation accuracy and macro-F1 strictly higher, and benign false positives and attack-as-benign counts no greater than expanded baseline; highest eligible validation macro-F1 wins.','baseline_validation':baseline_validation,'trials':trials,'selected':choice,'input_sha256':{str(p):digest(p) for p,_ in checks},'objective_sha256':digest(Path(__file__).with_name('adaptive_five_class_xgboost.py')),'script_sha256':digest(Path(__file__))}
    if selected:selected[4].save_model(a.output/'selected_adaptive.ubj')
    (a.output/'selection_before_test.json').write_text(json.dumps(decision,indent=2,allow_nan=False)+'\n')
    # Test has already been inspected in earlier studies; diagnostic only.
    test=splits.loc[splits['split']=='test',KEYS].merge(frame,on=KEYS,how='left',validate='one_to_one',indicator=True)
    if (test['_merge']!='both').any():raise ValueError('Missing test flow')
    tx=transform(test);ty=test['Label'].map(mapping).to_numpy(dtype=np.int64)
    result={'warning':WARNING,'selected':choice,'baseline_test':metrics(ty,base.predict(tx)),'selected_test':metrics(ty,selected[4].predict(xgb.DMatrix(tx,nthread=1)).argmax(axis=1) if selected else base.predict(tx)),'selection_sha256':digest(a.output/'selection_before_test.json')}
    (a.output/'test_diagnostic.json').write_text(json.dumps(result,indent=2,allow_nan=False)+'\n');print('SELECTED',json.dumps(choice),flush=True)

if __name__=='__main__':main()
