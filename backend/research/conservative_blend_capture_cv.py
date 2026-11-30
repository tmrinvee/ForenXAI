"""Post-hoc search for lower-FPR blend on previously inspected captures.
Train and threshold within nested capture folds; select among configurations only
for exploratory analysis. Run from repository root with --output a new path.
"""
import argparse,hashlib,json,sys,time
from pathlib import Path
import numpy as np,pandas as pd
sys.path.insert(0,str(Path(__file__).resolve().parent))
from gated_anomaly_capture_cv import RUN,SEEDS,fit_scores,metrics

WEIGHTS=(0.,.025,.05,.075,.1,.125,.15,.2,.25)
CAPS=(.005,.01,.02,.03,.04,.05)
GRID=np.r_[np.linspace(0,1,201),np.nextafter(1.,np.inf)]
def thresholds(y,s,g):
 """Exact 201-grid macro-F1 threshold satisfying each empirical FPR cap."""
 tp=len(s[y==1])-np.searchsorted(np.sort(s[y==1]),GRID,side='left');fp=len(s[y==0])-np.searchsorted(np.sort(s[y==0]),GRID,side='left')
 fn=np.sum(y==1)-tp;tn=np.sum(y==0)-fp
 fpos=np.divide(2*tp,2*tp+fp+fn,out=np.zeros_like(GRID),where=(2*tp+fp+fn)>0)
 fneg=np.divide(2*tn,2*tn+fp+fn,out=np.zeros_like(GRID),where=(2*tn+fp+fn)>0); f=(fpos+fneg)/2
 rates=[]
 for day in np.unique(g):
  v=s[(g==day)&(y==0)]
  if len(v):rates.append((len(v)-np.searchsorted(np.sort(v),GRID,side='left'))/len(v))
 worst=np.max(rates,axis=0);out={}
 for cap in CAPS:
  ok=np.flatnonzero(worst<=cap);best=np.max(f[ok]); idx=ok[np.flatnonzero(f[ok]==best)[-1]];out[cap]=float(GRID[idx])
 return out

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',required=True);a=p.parse_args();out=Path(a.output)
 if out.exists():raise FileExistsError(out)
 path=RUN/'train.pkl';d=pd.read_pickle(path).reset_index(drop=True);y=d.target.to_numpy();g=d.capture.to_numpy();labels=d.Label.astype(str).to_numpy();days=sorted(set(g)); names=[(w,c) for w in WEIGHTS for c in CAPS];runs={str((w,c)):[] for w,c in names};start=time.monotonic()
 for seed in SEEDS:
  pred={key:np.zeros(len(d),bool) for key in names};folds={key:[] for key in names}
  for outer in days:
   inside=g!=outer; inner=np.full((len(d),2),np.nan)
   for day in days:
    if day==outer:continue
    held=inside&(g==day);inner[held]=fit_scores(d,inside&(g!=day),held,seed)
   scores=fit_scores(d,inside,~inside,seed)
   for w in WEIGHTS:
    si=(1-w)*inner[inside,0]+w*inner[inside,1];so=(1-w)*scores[:,0]+w*scores[:,1];ts=thresholds(y[inside],si,g[inside])
    for cap in CAPS:
     key=w,cap;t=ts[cap];pred[key][~inside]=so>=t;folds[key].append({'capture':outer,'threshold':t})
   print('seed',seed,'outer',outer,'seconds',round(time.monotonic()-start,1),flush=True)
  for key in names:runs[str(key)].append({'seed':seed,'metrics':metrics(y,pred[key],g,labels),'folds':folds[key]})
 summary={key:{k:{'mean':float(np.mean([r['metrics'][k] for r in v])),'std':float(np.std([r['metrics'][k] for r in v],ddof=1))} for k in ('macro_f1','attack_recall','false_positive_rate')} for key,v in runs.items()}
 paths=[path,Path(__file__),Path(__file__).with_name('gated_anomaly_capture_cv.py'),Path(__file__).with_name('anomaly_augmented_capture_cv.py')]
 result={'scope':'Exploratory post-hoc search after examining prior results. All captures previously inspected and same outer labels used to choose among many configurations; results optimistic. No untouched test or matched observed FPR.','protocol':'Nine fixed blend weights and six per-inner-capture empirical FPR caps. For each outer day, choose thresholds on inner capture held-out scores by macro-F1; 201-grid, largest threshold tie break. Fit scores on other days, apply threshold to outer day. Capture day/attack type confounded; seeds are not independent cases.','weights':WEIGHTS,'caps':CAPS,'models':runs,'summary':summary,'hashes':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2,allow_nan=False)+'\n')
 for key,s in summary.items():
  if s['false_positive_rate']['mean']<.012275 and s['attack_recall']['mean']>=.5419 and s['macro_f1']['mean']>=.7906: print('TARGET',key,{k:round(v['mean']*100,4) for k,v in s.items()},flush=True)
 print('Saved',out,flush=True)
if __name__=='__main__':main()
