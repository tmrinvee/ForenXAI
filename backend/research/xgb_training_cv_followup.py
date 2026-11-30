"""Select XGBoost changes on training captures and compare on prior validation.

Exploratory: all data/splits were previously inspected. Run from repository root:
  python backend/research/xgb_training_cv_followup.py --output /tmp/my_run.json
Uses local trusted pickle files. Output must not already exist.
"""
import argparse, hashlib, json, platform, time
from pathlib import Path
import numpy as np
import pandas as pd
import sklearn, xgboost
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, confusion_matrix
from xgboost import XGBClassifier

ROOT=Path(__file__).resolve().parents[2]
RUN=ROOT/'backend/research/runs/cse_exploratory'
FEATURES=['Flow Duration','Tot Fwd Pkts','Tot Bwd Pkts','TotLen Fwd Pkts','TotLen Bwd Pkts','Fwd Pkt Len Max','Fwd Pkt Len Mean','Bwd Pkt Len Max','Bwd Pkt Len Mean','Flow Byts/s','Flow Pkts/s','Flow IAT Mean','Flow IAT Std','Fwd IAT Mean','Bwd IAT Mean','Fwd Header Len','Bwd Header Len','Pkt Len Mean','Pkt Len Std','SYN Flag Cnt','ACK Flag Cnt','RST Flag Cnt','Down/Up Ratio']
# Fixed candidates; threshold and candidate selected solely using OOF training predictions.
CONFIGS={'original':{},'shallow':{'max_depth':2},'deep':{'max_depth':6},'regularized':{'min_child_weight':10,'reg_lambda':10},'subsampled':{'subsample':.8,'colsample_bytree':.8},'more_trees':{'n_estimators':160,'learning_rate':.05}}
def make(config):
 kw={'n_estimators':80,'max_depth':4,'learning_rate':.1,'objective':'binary:logistic','eval_metric':'logloss','n_jobs':1,'random_state':42};kw.update(config);return XGBClassifier(**kw)
def preprocess(train, hold):
 i=SimpleImputer(strategy='median',keep_empty_features=True); s=StandardScaler();return s.fit_transform(i.fit_transform(train[FEATURES])),s.transform(i.transform(hold[FEATURES]))
def calc(y,p,t):
 pred=p>=t; tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel(); return {'macro_f1':float(f1_score(y,pred,average='macro',zero_division=0)),'attack_recall':float(tp/(tp+fn)),'false_positive_rate':float(fp/(fp+tn)),'confusion_matrix':[[int(tn),int(fp)],[int(fn),int(tp)]]}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);a=parser.parse_args(); out=Path(a.output)
 if out.exists():raise FileExistsError(out)
 train=pd.read_pickle(RUN/'train.pkl').reset_index(drop=True);val=pd.read_pickle(RUN/'validation.pkl');y=train.target.to_numpy(); groups=train.capture.to_numpy(); names=sorted(np.unique(groups));results={}
 thresholds=np.linspace(.05,.95,91)
 for name,config in CONFIGS.items():
  oof=np.zeros(len(train))
  for day in names:
   inside=groups!=day; x,xv=preprocess(train.loc[inside],train.loc[~inside]);model=make(config);model.fit(x,y[inside]);oof[~inside]=model.predict_proba(xv)[:,1]
  feasible=[]
  for t in thresholds:
   # Per-training-capture empirical benign FPR guard; not a future guarantee.
   fprs=[np.mean(oof[(groups==day)&(y==0)]>=t) for day in names if np.any((groups==day)&(y==0))]
   if max(fprs)<=.05:feasible.append((f1_score(y,oof>=t,average='macro',zero_division=0),float(t)))
  if not feasible:
   results[name]={'eligible':False};continue
  _,t=max(feasible);metrics=calc(y,oof,t)
  results[name]={'eligible':True,'params':config,'threshold':t,'oof':metrics,'oof_max_capture_fpr':float(max(np.mean(oof[(groups==day)&(y==0)]>=t) for day in names))}
  print(name,results[name],flush=True)
 eligible=[k for k in CONFIGS if k!='original' and results[k]['eligible']]
 if not eligible:raise RuntimeError('No eligible modified candidate')
 selected=max(eligible,key=lambda k:(results[k]['oof']['macro_f1'],k))
 x,xv=preprocess(train,val);model=make(CONFIGS[selected]);model.fit(x,y);scores=model.predict_proba(xv)[:,1]
 rf=RandomForestClassifier(n_estimators=80,min_samples_leaf=3,n_jobs=1,random_state=42);rf.fit(x,y);rf_scores=rf.predict_proba(xv)[:,1]
 result={'scope':'Exploratory development; all data previously inspected. Candidate and threshold selected only by five leave-one-training-capture-out scores. No independent final test. FPR constraint empirical and may not transfer. Attack types confounded with capture.', 'protocol':'Original RF at fixed 0.5 versus selected modified XGBoost at training-OOF selected threshold. Comparisons include threshold and algorithm changes; not a matched operating point.', 'candidate_configs':CONFIGS,'training_cv_candidates':results,'selected':selected,'validation':{'random_forest_fixed_0.5':calc(val.target,rf_scores,.5),'modified_xgboost':calc(val.target,scores,results[selected]['threshold'])},'versions':{'python':platform.python_version(),'sklearn':sklearn.__version__,'xgboost':xgboost.__version__},'hashes':{'train':sha(RUN/'train.pkl'),'validation':sha(RUN/'validation.pkl'),'script':sha(Path(__file__))}}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n'); print('SELECTED',selected,'VALIDATION',result['validation'],flush=True)
if __name__=='__main__':main()
