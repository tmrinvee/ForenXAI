"""Post-hoc one-seed ablation; capture-nested thresholds, prior inspected data."""
import argparse, hashlib, json, sys
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
sys.path.insert(0,str(Path(__file__).resolve().parent))
from anomaly_augmented_capture_cv import RUN,FEATURES,make,metrics,select

def fit(data,train,test):
 imp=SimpleImputer(strategy='median',keep_empty_features=True);x=imp.fit_transform(data.loc[train,FEATURES]);xt=imp.transform(data.loc[test,FEATURES]);y=data.loc[train,'target'].to_numpy();benign=x[y==0]
 iso=IsolationForest(n_estimators=64,max_samples=min(512,len(benign)),random_state=42,n_jobs=1).fit(benign)
 low=np.quantile(benign,.01,axis=0);high=np.quantile(benign,.99,axis=0)
 def augment(z,which):
  arr=[]
  if which in ('iso_only','regularized_both'):arr.append(-iso.score_samples(z))
  if which in ('tails_only','regularized_both'):arr.extend([(z<low).mean(axis=1),(z>high).mean(axis=1)])
  return np.column_stack([z,*arr])
 specs={'base':(None,{}),'iso_only':('iso_only',{}),'tails_only':('tails_only',{}),'regularized_both':('regularized_both',{'max_depth':3,'min_child_weight':10})}
 return np.column_stack([make(cfg).fit(x if feat is None else augment(x,feat),y).predict_proba(xt if feat is None else augment(xt,feat))[:,1] for feat,cfg in specs.values()])
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',required=True);a=p.parse_args();out=Path(a.output)
 if out.exists():raise FileExistsError(out)
 path=RUN/'train.pkl';d=pd.read_pickle(path).reset_index(drop=True);y=d.target.to_numpy();g=d.capture.to_numpy();labels=d.Label.astype(str).to_numpy();days=sorted(set(g));names=('base','iso_only','tails_only','regularized_both');pred={n:np.zeros(len(d),bool) for n in names};folds={n:[] for n in names}
 for outer in days:
  inside=g!=outer;inner=np.zeros((len(d),len(names)))
  for day in days:
   if day==outer:continue
   inner[inside&(g==day)]=fit(d,inside&(g!=day),inside&(g==day))
  scores=fit(d,inside,~inside)
  for j,n in enumerate(names):
   t=select(y[inside],inner[inside,j],g[inside],.05);pred[n][~inside]=scores[:,j]>=t;folds[n].append({'capture':outer,'threshold':t})
  print('held out',outer,flush=True)
 result={'scope':'Exploratory one seed ablation suggested after observing previous results; same inspected capture data. Inner threshold per-capture empirical FPR cap 5%, not a future guarantee. No independent replication.','source_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'methods':{n:{'metrics':metrics(y,pred[n],g,labels),'folds':folds[n]} for n in names}}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n')
 for n in names:
  m=result['methods'][n]['metrics'];print(n,{k:round(m[k],4) for k in ('macro_f1','attack_recall','false_positive_rate')},flush=True)
if __name__=='__main__':main()
