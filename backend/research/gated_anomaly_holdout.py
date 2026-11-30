"""Evaluate post-hoc chosen 10% blend on previously inspected holdout samples.
Thresholds from training-capture OOF predictions only; results not independent.
"""
import argparse, hashlib, json, sys
from pathlib import Path
import numpy as np,pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
sys.path.insert(0,str(Path(__file__).resolve().parent))
from gated_anomaly_capture_cv import RUN,FEATURES,fit_scores,compute,select,metrics,SEEDS

def scores(d,train,test,seed):
 imp=SimpleImputer(strategy='median',keep_empty_features=True);x=imp.fit_transform(d.loc[train,FEATURES]);xt=imp.transform(d.loc[test,FEATURES]);y=d.loc[train,'target'].to_numpy()
 rf=RandomForestClassifier(n_estimators=80,min_samples_leaf=3,n_jobs=1,random_state=seed).fit(x,y)
 return np.column_stack([rf.predict_proba(xt)[:,1],fit_scores(d,train,test,seed)])
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',required=True);a=p.parse_args();out=Path(a.output)
 if out.exists():raise FileExistsError(out)
 train=pd.read_pickle(RUN/'train.pkl');val=pd.read_pickle(RUN/'validation.pkl');test=pd.read_pickle(RUN/'test.pkl');data=pd.concat([train,val,test],ignore_index=True);n=len(train);inside=np.arange(len(data))<n;g=data.capture.to_numpy();y=data.target.to_numpy();label=data.Label.astype(str).to_numpy();days=sorted(set(g[inside]));results=[]
 for seed in SEEDS:
  inner=np.full((len(data),3),np.nan)
  for day in days:
   hold=inside&(g==day);inner[hold]=scores(data,inside&(g!=day),hold,seed)
  def get(s,name):
   return s[:,0] if name=='random_forest' else (s[:,1] if name=='xgboost' else compute(s[:,1:],name))
  names=['random_forest','xgboost','blend_0.1','blend_1.0'];thresholds={name:select(y[inside],get(inner[inside],name),g[inside],.05) for name in names}
  split_results={}
  for split,mask in [('validation',(np.arange(len(data))>=n)&(np.arange(len(data))<n+len(val))),('previously_inspected_test',np.arange(len(data))>=n+len(val))]:
   s=scores(data,inside,mask,seed);split_results[split]={name:metrics(y[mask],get(s,name)>=thresholds[name],g[mask],label[mask]) for name in names}
  results.append({'seed':seed,'thresholds':thresholds,'results':split_results});print('seed',seed,'complete',flush=True)
 summary={}
 for split in ['validation','previously_inspected_test']:
  summary[split]={name:{k:{'mean':float(np.mean([r['results'][split][name][k] for r in results])),'std':float(np.std([r['results'][split][name][k] for r in results],ddof=1))} for k in ('macro_f1','attack_recall','false_positive_rate')} for name in ['random_forest','xgboost','blend_0.1','blend_1.0']}
 paths=[RUN/'train.pkl',RUN/'validation.pkl',RUN/'test.pkl',Path(__file__),Path(__file__).with_name('gated_anomaly_capture_cv.py'),Path(__file__).with_name('anomaly_augmented_capture_cv.py')]
 result={'scope':'Post-hoc development: 10% blend selected after examining training cross-capture results; validation and test samples and labels previously inspected. No untouched independent test, significance claim or deployment.','method':'For each seed, fixed settings, independently chosen model thresholds from leave-one-training-capture-out scores under 5% benign FPR per capture; fit on all training captures and predict each heldout split. Caps not future guarantees.','runs':results,'summary':summary,'hashes':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2,allow_nan=False)+'\n');print(json.dumps(summary,indent=2),flush=True)
if __name__=='__main__':main()
