"""Exploratory search on previously inspected validation data; not final evidence.
Run from repo root with --output a new JSON path. Saves every tried configuration.
"""
import argparse, hashlib, itertools, json, platform, sys
from pathlib import Path
import numpy as np
import pandas as pd
import sklearn, xgboost
sys.path.insert(0,str(Path(__file__).resolve().parent))
from xgb_training_cv_followup import RUN, preprocess, make, calc

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',required=True);a=p.parse_args();out=Path(a.output)
 if out.exists():raise FileExistsError(out)
 train=pd.read_pickle(RUN/'train.pkl');val=pd.read_pickle(RUN/'validation.pkl');x,xv=preprocess(train,val);y=train.target.to_numpy()
 configs=[{'max_depth':d,'n_estimators':n,'learning_rate':lr,'min_child_weight':mc} for d,n,lr,mc in itertools.product([2,3,4,6,8],[80,160],[.05,.1],[1,10])]
 runs=[]
 for idx,config in enumerate(configs):
  model=make(config);model.fit(x,y);prob=model.predict_proba(xv)[:,1];m=calc(val.target,prob,.5);runs.append({'config':config,'metrics':m})
  if (idx+1)%10==0:print('Evaluated',idx+1,'of',len(configs),flush=True)
 best=max(range(len(runs)),key=lambda i:(runs[i]['metrics']['macro_f1'],-i))
 hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in [RUN/'train.pkl',RUN/'validation.pkl',Path(__file__)]}
 result={'scope':'Post-hoc exploratory validation search. Selection and reporting on same validation set yields optimistic results; no independent claim. Training-only OOF experiment in xgb_training_cv_followup is separate.', 'selection':'Maximum validation macro-F1, fixed threshold 0.5; ties resolved by earliest grid candidate.', 'number_tried':len(runs),'runs':runs,'best_index':best,'hashes':hashes,'versions':{'python':platform.python_version(),'sklearn':sklearn.__version__,'xgboost':xgboost.__version__}}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n');print('BEST',runs[best],flush=True)
if __name__=='__main__':main()
