"""Exploratory nested capture evaluation of benign-anomaly augmented XGBoost.

Run from repo root: python backend/research/anomaly_augmented_capture_cv.py --output /tmp/results.json
All data were previously examined. This is research only; no model is deployed.
"""
import argparse, hashlib, json, platform, sys, time
from pathlib import Path
import numpy as np
import pandas as pd
import sklearn, xgboost
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.metrics import confusion_matrix, f1_score
sys.path.insert(0,str(Path(__file__).resolve().parent))
from xgb_training_cv_followup import RUN,FEATURES,make

SEEDS=(11,42,73)
METHODS=('random_forest','xgboost','augmented_xgboost','anomaly_only','union')
def metrics(y,p,groups,labels):
 p=np.asarray(p,dtype=bool);y=np.asarray(y);tn,fp,fn,tp=confusion_matrix(y,p,labels=[0,1]).ravel()
 per={}
 for g in sorted(np.unique(groups)):
  sub=groups==g; yy=y[sub];pp=p[sub]; tn0,fp0,fn0,tp0=confusion_matrix(yy,pp,labels=[0,1]).ravel()
  per[g]={'attack_recall':float(tp0/(tp0+fn0)) if tp0+fn0 else None,'false_positive_rate':float(fp0/(fp0+tn0)) if fp0+tn0 else None,'counts':[int(tn0),int(fp0),int(fn0),int(tp0)]}
 subtype=[]
 for day,lab in sorted(set(zip(groups,labels))):
  mask=(groups==day)&(labels==lab);subtype.append({'capture':day,'label':lab,'rows':int(mask.sum()),'flagged':int(p[mask].sum())})
 return {'macro_f1':float(f1_score(y,p,average='macro',zero_division=0)),'attack_recall':float(tp/(tp+fn)),'false_positive_rate':float(fp/(fp+tn)),'attack_precision':float(tp/(tp+fp)) if tp+fp else None,'confusion_matrix':[[int(tn),int(fp)],[int(fn),int(tp)]],'per_capture':per,'subtypes':subtype}

def select(y,score,groups,cap):
 best=None
 for t in np.r_[np.linspace(0,1,201),np.nextafter(1.,np.inf)]:
  p=score>=t
  if any(p[(groups==g)&(y==0)].mean()>cap for g in np.unique(groups) if np.any((groups==g)&(y==0))):continue
  tp=np.sum(p & (y==1));fp=np.sum(p & (y==0));fn=np.sum(~p & (y==1));tn=np.sum(~p & (y==0))
  f=.5*((2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else 0)+(2*tn/(2*tn+fp+fn) if 2*tn+fp+fn else 0));choice=(f,t)
  if best is None or choice>best:best=choice
 return float(best[1])

def build_features(x,ref,model):
 low=np.quantile(ref,.01,axis=0); high=np.quantile(ref,.99,axis=0)
 def transform(z):
  anomaly=-model.score_samples(z)
  tail_low=(z<low).mean(axis=1);tail_high=(z>high).mean(axis=1)
  return np.column_stack((z,anomaly,tail_low,tail_high))
 return transform(x), transform

def fit_scores(data,fit,held,seed):
 imp=SimpleImputer(strategy='median',keep_empty_features=True);x=imp.fit_transform(data.loc[fit,FEATURES]);xh=imp.transform(data.loc[held,FEATURES]);y=data.loc[fit,'target'].to_numpy();benign=x[y==0]
 rf=RandomForestClassifier(n_estimators=80,min_samples_leaf=3,n_jobs=1,random_state=seed).fit(x,y)
 base=make({'random_state':seed}).fit(x,y)
 iso=IsolationForest(n_estimators=64,max_samples=min(512,len(benign)),random_state=seed,n_jobs=1).fit(benign)
 xa,transform=build_features(x,benign,iso);ah=transform(xh);mod=make({'random_state':seed}).fit(xa,y)
 reference=np.sort(-iso.score_samples(benign));rank=np.searchsorted(reference,-iso.score_samples(xh),side='right')/len(reference)
 return np.column_stack((rf.predict_proba(xh)[:,1],base.predict_proba(xh)[:,1],mod.predict_proba(ah)[:,1],rank))

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);args=parser.parse_args();out=Path(args.output)
 if out.exists():raise FileExistsError(out)
 path=RUN/'train.pkl';data=pd.read_pickle(path).reset_index(drop=True);y=data.target.to_numpy();groups=data.capture.to_numpy();labels=data.Label.astype(str).to_numpy();days=sorted(np.unique(groups));all_results={m:[] for m in METHODS};start=time.monotonic()
 for seed in SEEDS:
  predictions={m:np.zeros(len(data),bool) for m in METHODS};folds={m:[] for m in METHODS}
  for outer in days:
   inside=groups!=outer;inner=np.empty((len(data),4));inner[:]=np.nan
   for day in days:
    if day==outer:continue
    train=inside&(groups!=day);held=inside&(groups==day);inner[held]=fit_scores(data,train,held,seed)
   scores=fit_scores(data,inside,~inside,seed)
   configs={'random_forest':[(0,.05)],'xgboost':[(1,.05)],'augmented_xgboost':[(2,.05)],'anomaly_only':[(3,.05)],'union':[(1,.025),(3,.025)]}
   for name,config in configs.items():
    thresholds=[(k,select(y[inside],inner[inside,k],groups[inside],cap)) for k,cap in config]
    flag=np.zeros((~inside).sum(),bool)
    for k,t in thresholds:flag|=scores[:,k]>=t
    predictions[name][~inside]=flag;folds[name].append({'capture':outer,'thresholds':thresholds})
   print('seed',seed,'outer',outer,'elapsed',round(time.monotonic()-start,1),flush=True)
  for name in METHODS:all_results[name].append({'seed':seed,'metrics':metrics(y,predictions[name],groups,labels),'folds':folds[name]})
 summary={}
 for name,runs in all_results.items():
  summary[name]={k:{'mean':float(np.mean([r['metrics'][k] for r in runs])),'std':float(np.std([r['metrics'][k] for r in runs],ddof=1))} for k in ('macro_f1','attack_recall','false_positive_rate')}
 result={'scope':'Post-hoc exploratory, same previously inspected CSE captures and methods; not a held-out independent test. Source labels and extraction not independently validated; capture and attack type confounded. Uniform 1500-row sample per capture; five capture days; seed variation is not independent replication.','predefined_primary':'Pooled attack recall with observed FPR and per-capture outcomes; per-capture inner FPR constraint 5% is empirical and not a future guarantee.','method':'Fit Isolation Forest on training-benign flows only; augment XGBoost inputs with raw anomaly score and proportions of features below/above 1st/99th training-benign percentiles. Median imputer and thresholds fit only within outer training captures. In-sample anomaly features used for fitting XGBoost; ranks use training-benign reference and are not calibrated. Union uses separate 2.5% empirical caps; no automatic deployment.','source_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'seeds':SEEDS,'models':all_results,'summary':summary,'versions':{'python':platform.python_version(),'sklearn':sklearn.__version__,'xgboost':xgboost.__version__}}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2,allow_nan=False)+'\n');print(json.dumps(summary,indent=2),flush=True)
if __name__=='__main__':main()
