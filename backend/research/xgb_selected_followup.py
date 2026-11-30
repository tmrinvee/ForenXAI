"""Evaluate validation-selected XGBoost on the previously inspected test sample.
Run from repo root with --output a new JSON path. SHAP uses native XGBoost
TreeSHAP in raw-margin units for the binary research classifier.
"""
import argparse, hashlib, json, platform, sys
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
import xgboost as xgb
import sklearn
sys.path.insert(0,str(Path(__file__).resolve().parent))
from xgb_training_cv_followup import RUN, FEATURES, make, calc

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',required=True);a=p.parse_args();out=Path(a.output)
 if out.exists():raise FileExistsError(out)
 search=RUN.parent/'xgb_search_exploratory/results.json';record=json.loads(search.read_text());best=record['runs'][record['best_index']];config=best['config']
 train=pd.read_pickle(RUN/'train.pkl');val=pd.read_pickle(RUN/'validation.pkl');test=pd.read_pickle(RUN/'test.pkl');imp=SimpleImputer(strategy='median',keep_empty_features=True);scaler=StandardScaler();x=scaler.fit_transform(imp.fit_transform(train[FEATURES])); model=make(config);model.fit(x,train.target);rf=RandomForestClassifier(n_estimators=80,min_samples_leaf=3,n_jobs=1,random_state=42);rf.fit(x,train.target)
 results={}
 for split,frame in [('validation',val),('previously_inspected_test',test)]:
  X=scaler.transform(imp.transform(frame[FEATURES])); pred=model.predict_proba(X)[:,1];pred_rf=rf.predict_proba(X)[:,1]
  by_capture={}
  for day in sorted(frame.capture.unique()):
   mask=(frame.capture==day).to_numpy(); counts=frame.target.to_numpy()[mask]
   if len(np.unique(counts))<2: continue
   by_capture[day]={'modified_xgboost':calc(counts,pred[mask],.5),'random_forest':calc(counts,pred_rf[mask],.5)}
  results[split]={'modified_xgboost':calc(frame.target,pred,.5),'random_forest':calc(frame.target,pred_rf,.5),'per_capture_with_both_classes':by_capture}
 Xv=scaler.transform(imp.transform(val[FEATURES]));dm=xgb.DMatrix(Xv);contrib=model.get_booster().predict(dm,pred_contribs=True);margin=model.get_booster().predict(dm,output_margin=True)
 shap={'method':'XGBoost native TreeSHAP pred_contribs, raw binary margin','reference':'tree-path-dependent training statistics','sample':'All 3000 validation flows, not independent; weighted by observed validation mix','features':[{'feature':f,'mean_abs_shap':float(v)} for f,v in sorted(zip(FEATURES,np.abs(contrib[:,:-1]).mean(axis=0)),key=lambda x:-x[1])],'mean_base_value':float(contrib[:,-1].mean()),'max_additivity_error':float(np.max(np.abs(contrib.sum(axis=1)-margin)))}
 files=[RUN/'train.pkl',RUN/'validation.pkl',RUN/'test.pkl',search,Path(__file__)]; hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
 result={'scope':'Validation-selected model from 40 tried configurations. Validation performance is selection-biased. Test source labels and previous test outputs were already inspected; test is exploratory and not an untouched final assessment. Both methods fit on identical training rows, identical preprocessing, threshold 0.5. No further tuning on test in this script.','selected_config':config,'search_count':record['number_tried'],'results':results,'shap':shap,'hashes':hashes,'versions':{'python':platform.python_version(),'sklearn':sklearn.__version__,'xgboost':xgb.__version__}}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(results,indent=2),flush=True)
if __name__=='__main__':main()
