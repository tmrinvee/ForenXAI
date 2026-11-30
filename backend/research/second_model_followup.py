"""Post-hoc second-ranked model follow-up on the previously examined CSE split.
Run from the repository root: python backend/research/second_model_followup.py
All methods use the same training/validation samples, threshold and features.
"""
import hashlib, json, time
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import confusion_matrix, f1_score
from xgboost import XGBClassifier
import sklearn, xgboost

ROOT = Path(__file__).resolve().parents[2]
RUN = ROOT / 'backend/research/runs/cse_exploratory'
OUT = ROOT / 'backend/research/runs/second_model_followup/results.json'
FEATURES = ['Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts', 'TotLen Fwd Pkts', 'TotLen Bwd Pkts', 'Fwd Pkt Len Max', 'Fwd Pkt Len Mean', 'Bwd Pkt Len Max', 'Bwd Pkt Len Mean', 'Flow Byts/s', 'Flow Pkts/s', 'Flow IAT Mean', 'Flow IAT Std', 'Fwd IAT Mean', 'Bwd IAT Mean', 'Fwd Header Len', 'Bwd Header Len', 'Pkt Len Mean', 'Pkt Len Std', 'SYN Flag Cnt', 'ACK Flag Cnt', 'RST Flag Cnt', 'Down/Up Ratio']
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def assess(y,p):
 pred=p>=.5; tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel()
 return {'macro_f1':float(f1_score(y,pred,average='macro',zero_division=0)), 'attack_recall':float(tp/(tp+fn)), 'false_positive_rate':float(fp/(fp+tn)), 'confusion_matrix':[[int(tn),int(fp)],[int(fn),int(tp)]]}
def weights(y,cap,mode):
 keys=[(int(y[i]),) if mode=='class' else (str(cap[i]),int(y[i])) for i in range(len(y))]
 counts={k:keys.count(k) for k in set(keys)}
 w=np.array([1/counts[k] for k in keys]); return w/w.mean()
def main():
 if OUT.exists(): raise FileExistsError(f'Results exist: {OUT}; preserve the original run')
 train=pd.read_pickle(RUN/'train.pkl'); val=pd.read_pickle(RUN/'validation.pkl')
 imp=SimpleImputer(strategy='median',keep_empty_features=True); scaler=StandardScaler()
 x=scaler.fit_transform(imp.fit_transform(train[FEATURES])); xv=scaler.transform(imp.transform(val[FEATURES])); y=train.target.to_numpy(); cap=train.capture.to_numpy()
 modes=['original','class','capture_class']; results={}
 for mode in modes:
  model=XGBClassifier(n_estimators=80,max_depth=4,learning_rate=.1,objective='binary:logistic',eval_metric='logloss',n_jobs=1,random_state=42)
  start=time.perf_counter(); model.fit(x,y,sample_weight=None if mode=='original' else weights(y,cap,mode)); p=model.predict_proba(xv)[:,1]
  results[mode]={'validation':assess(val.target.to_numpy(),p),'training_and_prediction_seconds':time.perf_counter()-start}
  print(mode,results[mode]['validation'],flush=True)
 result={'scope':'Post-hoc development only; validation and datasets were previously inspected. No untouched test and no causal or generalization claim.', 'selection_rule':'Compare validation macro-F1 at fixed 0.5 threshold; all candidates and results reported.', 'description':'Original XGBoost; inverse-frequency class weighting; inverse-frequency capture/class weighting. Preprocessing fit only on training rows.', 'features':FEATURES,'train_sha256':sha(RUN/'train.pkl'),'validation_sha256':sha(RUN/'validation.pkl'),'script_sha256':sha(Path(__file__)),'versions':{'sklearn':sklearn.__version__,'xgboost':xgboost.__version__},'results':results}
 OUT.parent.mkdir(parents=True,exist_ok=True); OUT.write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__': main()
