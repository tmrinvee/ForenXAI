"""Freeze and score the selected exploratory 7.5% anomaly blend.

This is a binary flow-level research model, separate from the desktop model.
Fit only from trusted local data; joblib files must come from trusted sources.
Run freeze once from the project root:
  python backend/research/locked_blend_model.py freeze --output backend/research/runs/locked_blend_7p5
The prior OOF threshold uses five training captures, seed 42, inner FPR cap 4%.
Development/validation/test datasets were previously inspected; not deployable.
"""
import argparse, hashlib, json, platform, sys, time
from pathlib import Path
import joblib, numpy as np, pandas as pd, sklearn, xgboost
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
sys.path.insert(0,str(Path(__file__).resolve().parent))
from anomaly_augmented_capture_cv import RUN,FEATURES,make

WEIGHT=.075
SEED=42

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def predict(artifact,frame):
 features=artifact['features'];weight=artifact['weight']
 missing=[name for name in features if name not in frame.columns]
 if missing:raise ValueError('Missing required research feature columns: '+', '.join(missing))
 x=artifact['imputer'].transform(frame[features]);iso=artifact['anomaly'];low=artifact['lower'];high=artifact['upper']
 aug=np.column_stack([x,-iso.score_samples(x),(x<low).mean(axis=1),(x>high).mean(axis=1)])
 ordinary=artifact['ordinary'].predict_proba(x)[:,1];augmented=artifact['augmented'].predict_proba(aug)[:,1]
 score=(1-weight)*ordinary+weight*augmented
 return score,score>=artifact['threshold']

def freeze(out):
 if out.exists() and any(out.iterdir()):raise FileExistsError(f'Output not empty: {out}')
 train_path=RUN/'train.pkl';train=pd.read_pickle(train_path);calibration=RUN.parent/'conservative_blend_holdout/results.json';cal=json.loads(calibration.read_text());run=next(r for r in cal['runs'] if r['seed']==SEED);threshold=run['thresholds']['blend_7p5pct_cap4pct']
 imputer=SimpleImputer(strategy='median',keep_empty_features=True);x=imputer.fit_transform(train[FEATURES]);y=train.target.to_numpy();benign=x[y==0]
 ordinary=make({'random_state':SEED}).fit(x,y);iso=IsolationForest(n_estimators=64,max_samples=min(512,len(benign)),random_state=SEED,n_jobs=1).fit(benign)
 low=np.quantile(benign,.01,axis=0);high=np.quantile(benign,.99,axis=0);aug=np.column_stack([x,-iso.score_samples(x),(x<low).mean(axis=1),(x>high).mean(axis=1)]);augmented=make({'random_state':SEED}).fit(aug,y)
 artifact={'imputer':imputer,'ordinary':ordinary,'anomaly':iso,'lower':low,'upper':high,'augmented':augmented,'threshold':threshold,'features':FEATURES,'weight':WEIGHT}
 # Reproduce the saved seed-42 metrics before publishing the fixed artifact.
 checks={}
 for name,split in [('validation','validation'),('previously_inspected_test','test')]:
  frame=pd.read_pickle(RUN/(split+'.pkl'));score,flags=predict(artifact,frame);ytest=frame.target.to_numpy();cm=[[int(np.sum(~flags & (ytest==0))),int(np.sum(flags & (ytest==0)))],[int(np.sum(~flags & (ytest==1))),int(np.sum(flags & (ytest==1)))]]
  expected=run['results'][name]['blend_7p5pct_cap4pct']['confusion_matrix']
  if cm!=expected:raise RuntimeError(f'{name}: reproduced {cm}, expected {expected}; refusing to freeze')
  checks[name]={'rows':len(frame),'confusion_matrix':cm,'sha256':sha(RUN/(split+'.pkl'))}
 out.mkdir(parents=True,exist_ok=True);model_path=out/'model.joblib';joblib.dump(artifact,model_path,compress=3)
 manifest={'status':'Frozen research candidate; not integrated into desktop or independently validated; not an operational detector.','model':'0.925 * ordinary XGBoost + 0.075 * anomaly-augmented XGBoost','seed':SEED,'threshold':threshold,'threshold_rule':'maximize inner OOF macro-F1 subject to 4% empirical benign FPR in each training capture, fixed 201-point grid; empirical not guaranteed','training':'7500 previously inspected training flows from five capture days; isolation forest fitted only on benign training rows; training feature scores in-sample.','features':FEATURES,'augmentation':['negative IsolationForest score','fraction below benign 1st percentile','fraction above benign 99th percentile'],'model_sha256':sha(model_path),'training_sha256':sha(train_path),'calibration_results_sha256':sha(calibration),'script_sha256':sha(__file__),'versions':{'python':platform.python_version(),'numpy':np.__version__,'pandas':pd.__version__,'sklearn':sklearn.__version__,'xgboost':xgboost.__version__,'joblib':joblib.__version__},'reproduction_checks':checks,'limits':'Post-hoc selection and previously inspected data. No PCAP extractor compatibility verified. Output not a calibrated probability or proof of attack. Only load trusted joblib files.'}
 (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n');print(json.dumps(manifest,indent=2))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('action',choices=['freeze']);p.add_argument('--output',required=True);a=p.parse_args();freeze(Path(a.output))
