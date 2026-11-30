"""Assess a post-hoc selected conservative blend on inspected holdouts.
All configurations previously developed; labels were inspected. Not a final test.
"""
import argparse,hashlib,json,sys
from pathlib import Path
import numpy as np,pandas as pd
sys.path.insert(0,str(Path(__file__).resolve().parent))
from gated_anomaly_holdout import RUN,SEEDS,scores,select,metrics

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',required=True);a=p.parse_args();out=Path(a.output)
 if out.exists():raise FileExistsError(out)
 train=pd.read_pickle(RUN/'train.pkl');val=pd.read_pickle(RUN/'validation.pkl');test=pd.read_pickle(RUN/'test.pkl');data=pd.concat([train,val,test],ignore_index=True);n=len(train);i=np.arange(len(data));inside=i<n;g=data.capture.to_numpy();y=data.target.to_numpy();labs=data.Label.astype(str).to_numpy();days=sorted(set(g[inside]));runs=[]
 methods={'random_forest_4pct':(None,.04),'xgboost_4pct':(0.,.04),'blend_7p5pct_cap4pct':(.075,.04),'previous_blend_10pct_cap5pct':(.1,.05)}
 def score(a,w):return a[:,0] if w is None else (1-w)*a[:,1]+w*a[:,2]
 for seed in SEEDS:
  inner=np.full((len(data),3),np.nan)
  for day in days:
   hold=inside&(g==day);inner[hold]=scores(data,inside&(g!=day),hold,seed)
  thresholds={name:select(y[inside],score(inner[inside],w),g[inside],cap) for name,(w,cap) in methods.items()}; evaluations={}
  for split,mask in [('validation',(i>=n)&(i<n+len(val))),('previously_inspected_test',i>=n+len(val))]:
   raw=scores(data,inside,mask,seed);evaluations[split]={name:metrics(y[mask],score(raw,w)>=thresholds[name],g[mask],labs[mask]) for name,(w,cap) in methods.items()}
  runs.append({'seed':seed,'thresholds':thresholds,'results':evaluations});print('seed',seed,'complete',flush=True)
 summary={split:{name:{k:{'mean':float(np.mean([r['results'][split][name][k] for r in runs])),'std':float(np.std([r['results'][split][name][k] for r in runs],ddof=1))} for k in ('attack_recall','false_positive_rate','macro_f1')} for name in methods} for split in ['validation','previously_inspected_test']}
 paths=[RUN/'train.pkl',RUN/'validation.pkl',RUN/'test.pkl',Path(__file__),Path(__file__).with_name('gated_anomaly_holdout.py'),Path(__file__).with_name('gated_anomaly_capture_cv.py'),Path(__file__).with_name('anomaly_augmented_capture_cv.py')]
 result={'scope':'Post-hoc selected on inspected five-capture development folds. All validation and test samples previously examined. No independent final validation, no statistical superiority claim.','method':'Threshold by leave-one-training-capture-out macro-F1 subject to method-specific inner empirical per-capture FPR cap. Then fit on all training captures and evaluate inspected splits. RF and XGB use same 4% cap as 7.5% blend; prior blend uses 5%.','runs':runs,'summary':summary,'hashes':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2,allow_nan=False)+'\n');print(json.dumps(summary,indent=2),flush=True)
if __name__=='__main__':main()
