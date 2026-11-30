"""Exploratory adaptive selection on previously inspected validation; not independent."""
from __future__ import annotations
import argparse, json, time
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from research.adaptive_five_class_xgboost import train_adaptive
from research.run_adaptive_exploratory_comparison import CLASSES, KEYS, WARNING, digest, metrics

# Fixed candidate list. Selection uses only validation, never the test values.
CANDIDATES = [(3.0, benign, fraction) for benign in (0.1, 0.25, 1.0) for fraction in (0.1, 0.25, 0.5)]

def main():
    p=argparse.ArgumentParser();p.add_argument('--data-dir',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    if a.output.exists(): raise FileExistsError('Use a new output folder')
    source=a.data_dir/'candidate_flows.csv'; meta_path=a.data_dir/'candidate_metadata.json'; split_path=a.data_dir/'model_results/split_assignments.csv'; old=a.data_dir/'model_results/metrics.json'
    meta=json.loads(meta_path.read_text()); prev=json.loads(old.read_text()); features=meta['feature_order']
    if meta['status'] != 'UNVERIFIED_EXPLORATORY_ONLY' or meta['classes'] != list(CLASSES) or len(features)!=76: raise ValueError('Unexpected data schema')
    if digest(source)!=meta['output_sha256'] or digest(split_path)!=prev['split_assignments_sha256']: raise ValueError('Source hash mismatch')
    data=pd.read_csv(source,low_memory=False); assignment=pd.read_csv(split_path)
    if data.duplicated(KEYS).any() or assignment.duplicated(KEYS).any(): raise ValueError('Duplicate identities')
    frame=assignment.merge(data,on=KEYS,how='left',validate='one_to_one',indicator=True)
    if (frame['_merge']!='both').any() or set(frame['split'])!={'train','validation','test'}: raise ValueError('Split mismatch')
    masks={s:(frame['split']==s).to_numpy() for s in ('train','validation','test')}
    n=frame[features].apply(pd.to_numeric,errors='raise').replace([np.inf,-np.inf],np.nan)
    imp=SimpleImputer(strategy='median',keep_empty_features=True);scaler=StandardScaler()
    X={'train':np.asarray(scaler.fit_transform(imp.fit_transform(n.loc[masks['train']])),dtype=np.float32)}
    X['validation']=np.asarray(scaler.transform(imp.transform(n.loc[masks['validation']])),dtype=np.float32)
    # Test scoring is deferred until after validation selection is saved.
    y=frame['Label'].map({c:i for i,c in enumerate(CLASSES)}).to_numpy(dtype=np.int64)
    train_y=y[masks['train']]; val_y=y[masks['validation']]; groups=frame.loc[masks['train'],'CaptureID'].to_numpy()
    matrix=xgb.DMatrix(X['train'],label=train_y,nthread=1);v=xgb.DMatrix(X['validation'],nthread=1)
    params={'objective':'multi:softprob','num_class':5,'tree_method':'hist','max_depth':5,'eta':.06,'seed':42,'nthread':1}
    t=time.perf_counter();baseline=xgb.train(params,matrix,num_boost_round=80);base_train=time.perf_counter()-t
    b=metrics(val_y,baseline.predict(v).argmax(axis=1)); results=[]; selected=None; best=b['macro_f1']
    a.output.mkdir(parents=True)
    baseline.save_model(a.output/'standard.ubj');joblib.dump({'imputer':imp,'scaler':scaler,'feature_order':features},a.output/'preprocessor.joblib')
    for tau,benign,fraction in CANDIDATES:
        t=time.perf_counter();model=train_adaptive(X['train'],train_y,groups,tau=tau,benign_prior=benign,adaptive_fraction=fraction,rounds=80,max_depth=5,learning_rate=.06,seed=42,nthread=1); elapsed=time.perf_counter()-t
        m=metrics(val_y,model.predict(v).argmax(axis=1)); eligible=m['benign_false_positives']<=b['benign_false_positives'] and m['attacks_predicted_benign']<=b['attacks_predicted_benign'] and m['macro_f1']>b['macro_f1']
        record={'tau':tau,'benign_prior':benign,'adaptive_fraction':fraction,'training_seconds':elapsed,'eligible':eligible,'validation':m};results.append(record)
        print(f'tau={tau} benign_prior={benign} fraction={fraction}: F1={m["macro_f1"]:.6f}, benign_FP={m["benign_false_positives"]}, attack_as_benign={m["attacks_predicted_benign"]}, eligible={eligible}',flush=True)
        if eligible and m['macro_f1']>best:best=m['macro_f1'];selected=(tau,benign,fraction,model)
    sel={'warning':WARNING,'selection_rule':'Higher validation macro-F1 than standard with no more benign false positives and no more attacks predicted benign; otherwise keep standard.','baseline_validation':b,'baseline_training_seconds':base_train,'candidates':results,'selected':{'model':'adaptive','tau':selected[0],'benign_prior':selected[1],'adaptive_fraction':selected[2]} if selected else {'model':'standard'},'inputs':{str(f):digest(f) for f in (source,meta_path,split_path,old,Path(__file__),Path(__file__).with_name('adaptive_five_class_xgboost.py'))}}
    if selected:selected[3].save_model(a.output/'selected_adaptive.ubj')
    (a.output/'selection_before_test.json').write_text(json.dumps(sel,indent=2,allow_nan=False)+'\n')
    # Reused, already examined test: diagnostic only, never used for selection.
    x_test=np.asarray(scaler.transform(imp.transform(n.loc[masks['test']])),dtype=np.float32); test_y=y[masks['test']];test=xgb.DMatrix(x_test,nthread=1)
    comparison={'warning':WARNING,'baseline':metrics(test_y,baseline.predict(test).argmax(axis=1)),'selected':metrics(test_y,(selected[3] if selected else baseline).predict(test).argmax(axis=1)),'selected_config':sel['selected'],'selection_sha256':digest(a.output/'selection_before_test.json')}
    (a.output/'test_diagnostic.json').write_text(json.dumps(comparison,indent=2,allow_nan=False)+'\n')
    print('SELECTION',json.dumps(sel['selected']),flush=True);print('TEST',json.dumps(comparison),flush=True)

if __name__=='__main__':main()
