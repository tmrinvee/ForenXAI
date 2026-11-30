"""Post-hoc supervised/anomaly gate and score-blend study (not a final test).

Compare on same previously inspected capture folds; threshold selection uses inner
captures only. Run from repository root with --output a new results JSON path.
"""
import argparse, hashlib, json, sys, time
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
sys.path.insert(0,str(Path(__file__).resolve().parent))
from anomaly_augmented_capture_cv import RUN,FEATURES,make,metrics,select,build_features

SEEDS=(11,42,73)
WEIGHTS=(0.,.1,.25,.5,.75,1.)
METHODS=tuple('blend_'+str(w) for w in WEIGHTS)+('minimum','geometric_mean')
def fit_scores(data,train,test,seed):
 imp=SimpleImputer(strategy='median',keep_empty_features=True);x=imp.fit_transform(data.loc[train,FEATURES]);xt=imp.transform(data.loc[test,FEATURES]);y=data.loc[train,'target'].to_numpy(); benign=x[y==0]
 base=make({'random_state':seed}).fit(x,y)
 iso=IsolationForest(n_estimators=64,max_samples=min(512,len(benign)),random_state=seed,n_jobs=1).fit(benign)
 xa,transform=build_features(x,benign,iso);mod=make({'random_state':seed}).fit(xa,y)
 return np.column_stack([base.predict_proba(xt)[:,1],mod.predict_proba(transform(xt))[:,1]])
def compute(scores,name):
 a,b=scores[:,0],scores[:,1]
 if name=='minimum':return np.minimum(a,b)
 if name=='geometric_mean':return np.sqrt(a*b)
 w=float(name.split('_')[1]);return (1-w)*a+w*b

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',required=True);a=p.parse_args();out=Path(a.output)
 if out.exists():raise FileExistsError(out)
 path=RUN/'train.pkl';d=pd.read_pickle(path).reset_index(drop=True);y=d.target.to_numpy();g=d.capture.to_numpy();labels=d.Label.astype(str).to_numpy();days=sorted(set(g));reports={name:[] for name in METHODS};started=time.monotonic()
 for seed in SEEDS:
  pred={name:np.zeros(len(d),bool) for name in METHODS};folds={name:[] for name in METHODS}
  for outer in days:
   inside=g!=outer;inner=np.full((len(d),2),np.nan)
   for day in days:
    if day==outer:continue
    held=inside&(g==day);inner[held]=fit_scores(d,inside&(g!=day),held,seed)
   scores=fit_scores(d,inside,~inside,seed)
   for name in METHODS:
    t=select(y[inside],compute(inner[inside],name),g[inside],.05)
    pred[name][~inside]=compute(scores,name)>=t;folds[name].append({'capture':outer,'threshold':t})
   print('seed',seed,'held',outer,'seconds',round(time.monotonic()-started,1),flush=True)
  for name in METHODS:reports[name].append({'seed':seed,'metrics':metrics(y,pred[name],g,labels),'folds':folds[name]})
 summary={name:{k:{'mean':float(np.mean([r['metrics'][k] for r in runs])),'std':float(np.std([r['metrics'][k] for r in runs],ddof=1))} for k in ('macro_f1','attack_recall','false_positive_rate')} for name,runs in reports.items()}
 result={'scope':'Post-hoc exploratory development after inspecting prior results. All five captures previously inspected; no independent final test. Multiple weights tested, so selecting on these same results is optimistic. Attack/capture confounded.','method':'Fit plain and anomaly-augmented XGBoost on outer training folds; blend scores, or use minimum/geometric gate. The anomaly features use an Isolation Forest and per-feature tail fractions fitted on training benign rows. For each variant select threshold by macro-F1 on inner capture-held-out predictions, subject to 5% empirical FPR per inner capture. Thresholding per model and observed outer FPR differ.','seed_list':SEEDS,'models':reports,'summary':summary,'input_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'dependency_sha256':hashlib.sha256((Path(__file__).resolve().parent/'anomaly_augmented_capture_cv.py').read_bytes()).hexdigest()}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2,allow_nan=False)+'\n');print(json.dumps(summary,indent=2),flush=True)
if __name__=='__main__':main()
