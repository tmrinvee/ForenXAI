"""Exploratory train-only grouped CV; no test scores and no claims of generalization."""
import hashlib, json, os, platform, time
from pathlib import Path
for name in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'): os.environ.setdefault(name,'1')
import joblib, numpy as np, pandas as pd, sklearn, xgboost
from sklearn.impute import SimpleImputer
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier
from research.multiclass_benchmark import metrics

CLASSES=['Benign','DoS','DDoS','Brute Force','Reconnaissance']
ROOT=Path(__file__).resolve().parents[2]
DATA=ROOT/'research/exploratory_five_class'; PRIOR=DATA/'model_results'; OUT=DATA/'xgb_followup_round2'
WARNING=('EXPLORATORY ONLY: candidate flow labels are unverified; extractor has known defects; '
         'folds share captures and may share sessions; validation has been reused and inspected. '
         'Not evidence of superiority on new captures.')
# Prespecified before starting search. First is the original baseline.
CONFIGS=[{'n_estimators':32,'max_depth':4,'learning_rate':.1},
 {'n_estimators':64,'max_depth':4,'learning_rate':.1},
 {'n_estimators':128,'max_depth':4,'learning_rate':.1},
 {'n_estimators':64,'max_depth':6,'learning_rate':.1},
 {'n_estimators':128,'max_depth':6,'learning_rate':.05},
 {'n_estimators':128,'max_depth':5,'learning_rate':.08},
 {'n_estimators':96,'max_depth':5,'learning_rate':.1,'min_child_weight':3},
 {'n_estimators':128,'max_depth':5,'learning_rate':.08,'subsample':.85,'colsample_bytree':.85}]

def sha(path):
 h=hashlib.sha256()
 with Path(path).open('rb') as f:
  for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
 return h.hexdigest()
def model(cfg):
 return XGBClassifier(**cfg,objective='multi:softprob',num_class=5,eval_metric='mlogloss',tree_method='hist',n_jobs=1,random_state=42)
def calc(y,pred):
 r=metrics(y,pred,CLASSES);r['attack_predicted_benign']=int(((y!=0)&(pred==0)).sum());r['attack_support']=int((y!=0).sum());return r

def main():
 if OUT.exists() and any(OUT.iterdir()): raise RuntimeError('Output directory nonempty')
 meta=json.loads((DATA/'candidate_metadata.json').read_text()); prior=json.loads((PRIOR/'metrics.json').read_text())
 for path,expected in [(DATA/'candidate_flows.csv',meta['output_sha256']), (PRIOR/'split_assignments.csv',prior['split_assignments_sha256']), (PRIOR/'preprocessor.joblib',prior['preprocessor_sha256']), (PRIOR/'xgboost__original.joblib',prior['models']['xgboost__original']['sha256'])]:
  if sha(path)!=expected: raise ValueError(f'Input hash mismatch: {path}')
 if meta['status']!='UNVERIFIED_EXPLORATORY_ONLY' or meta['classes']!=CLASSES: raise ValueError('Unexpected candidate metadata')
 features=meta['feature_order']; assignments=pd.read_csv(PRIOR/'split_assignments.csv')
 # Explicitly discard test assignments before joining or scoring.
 assignments=assignments[assignments['split'].isin(['train','validation'])].copy()
 data=pd.read_csv(DATA/'candidate_flows.csv',low_memory=False); keys=['CaptureID','FlowCSVRow','Label']
 if assignments.duplicated(keys).any() or data.duplicated(keys).any(): raise ValueError('Nonunique keys')
 joined=assignments.merge(data,on=keys,how='left',validate='one_to_one',indicator=True)
 if not joined['_merge'].eq('both').all(): raise ValueError('Split rows missing')
 numeric=joined[features].apply(pd.to_numeric,errors='raise').replace([np.inf,-np.inf],np.nan)
 if not (pd.util.hash_pandas_object(numeric,index=False).astype(str)==joined['feature_vector_hash64'].astype(str)).all(): raise ValueError('Hash mismatch')
 mask=joined['split'].eq('train').to_numpy();X=numeric.loc[mask].reset_index(drop=True)
 y=np.array([CLASSES.index(label) for label in joined.loc[mask,'Label']]);groups=joined.loc[mask,'feature_vector_hash64'].astype(str).to_numpy()
 cv=StratifiedGroupKFold(n_splits=3,shuffle=True,random_state=9823);splits=list(cv.split(X,y,groups))
 if any(set(groups[tr]).intersection(groups[va]) for tr,va in splits): raise ValueError('Grouped-feature overlap')
 OUT.mkdir(parents=True,exist_ok=True)
 plan={'warning':WARNING,'candidate_configs':CONFIGS,'selection_rule':'Highest aggregate out-of-fold macro-F1 among candidates with no more benign false positives and no more attack-as-benign errors than original on the same out-of-fold rows. Baseline wins ties, otherwise first listed candidate wins.', 'cv':'3-fold StratifiedGroupKFold by exact feature hash, shuffle=True, seed=9823; preprocessing fit per fold','test_data_used_for_scoring':False,'validation_used_for_selection':False,'previous_test_already_inspected':True,'input_sha256':sha(DATA/'candidate_flows.csv'),'split_sha256':sha(PRIOR/'split_assignments.csv'),'script_sha256':sha(__file__)}
 (OUT/'plan_before_cv.json').write_text(json.dumps(plan,indent=2)+'\n');records=[]
 for i,cfg in enumerate(CONFIGS):
  pred=np.full(len(y),-1,dtype=int);folds=[];start=time.perf_counter()
  for tr,va in splits:
   imp=SimpleImputer(strategy='median',keep_empty_features=True);scale=StandardScaler()
   xtr=np.asarray(scale.fit_transform(imp.fit_transform(X.iloc[tr])),dtype=np.float32);xva=np.asarray(scale.transform(imp.transform(X.iloc[va])),dtype=np.float32)
   estimator=model(cfg);estimator.fit(xtr,y[tr]);pred[va]=estimator.predict(xva);folds.append(calc(y[va],pred[va]))
  if (pred<0).any(): raise ValueError('Missing OOF prediction')
  result=calc(y,pred);records.append({'trial':i,'config':cfg,'out_of_fold':result,'folds':folds,'seconds':time.perf_counter()-start})
  print(f"trial {i}: macro-F1={result['macro_f1_all_manifest_classes']:.6f}, benign false positives={result['benign_predicted_as_attack']}/{result['benign_support']}, attacks predicted benign={result['attack_predicted_benign']}",flush=True)
 b=records[0]['out_of_fold'];eligible=[r for r in records if r['out_of_fold']['benign_predicted_as_attack']<=b['benign_predicted_as_attack'] and r['out_of_fold']['attack_predicted_benign']<=b['attack_predicted_benign']]
 best=min(eligible,key=lambda r:(-r['out_of_fold']['macro_f1_all_manifest_classes'],r['trial']))
 prep=joblib.load(PRIOR/'preprocessor.joblib')
 if prep['feature_order']!=features: raise ValueError('Feature order mismatch')
 xtr=np.asarray(prep['scaler'].transform(prep['imputer'].transform(X)),dtype=np.float32);estimator=model(best['config']);estimator.fit(xtr,y)
 model_path=OUT/'selected_xgboost.joblib';joblib.dump(estimator,model_path)
 selection={'warning':WARNING,'selected_trial':best['trial'],'selected_config':best['config'],'selected_model_sha256':sha(model_path),'eligible_trials':[r['trial'] for r in eligible],'records':records,'plan_sha256':sha(OUT/'plan_before_cv.json'),'preprocessor_sha256':sha(PRIOR/'preprocessor.joblib'),'versions':{'python':platform.python_version(),'numpy':np.__version__,'pandas':pd.__version__,'sklearn':sklearn.__version__,'xgboost':xgboost.__version__}}
 (OUT/'cv_selection_before_validation.json').write_text(json.dumps(selection,indent=2,allow_nan=False)+'\n')
 rows=[]
 for r in records:
  v=r['out_of_fold'];rows.append({'trial':r['trial'],'parameters':json.dumps(r['config'],sort_keys=True),'macro_f1':v['macro_f1_all_manifest_classes'],'accuracy':v['accuracy'],'benign_false_positives':v['benign_predicted_as_attack'],'benign_support':v['benign_support'],'attack_predicted_benign':v['attack_predicted_benign'],'attack_support':v['attack_support'],'eligible':r['trial'] in selection['eligible_trials'],'selected':r['trial']==best['trial']})
 pd.DataFrame(rows).to_csv(OUT/'training_cv_trials.csv',index=False)
 # Diagnostic validation only after model selection and artifact are saved. It was inspected before this run.
 m=joined['split'].eq('validation').to_numpy();yval=np.array([CLASSES.index(x) for x in joined.loc[m,'Label']]);xval=np.asarray(prep['scaler'].transform(prep['imputer'].transform(numeric.loc[m])),dtype=np.float32)
 orig=joblib.load(PRIOR/'xgboost__original.joblib');base=calc(yval,orig.predict(xval));selected=calc(yval,estimator.predict(xval))
 if not np.isclose(base['macro_f1_all_manifest_classes'],prior['models']['xgboost__original']['validation']['macro_f1_all_manifest_classes'],rtol=0,atol=1e-12): raise ValueError('Baseline validation did not reproduce')
 validation={'warning':WARNING,'selection_was_frozen_before_this_scoring':True,'independence':'validation was already used for prior selection; same captures as train','test_data_used_for_scoring':False,'original':base,'selected':selected,'selection_sha256':sha(OUT/'cv_selection_before_validation.json')}
 (OUT/'validation_diagnostic.json').write_text(json.dumps(validation,indent=2,allow_nan=False)+'\n')
 print('Selected trial',best['trial'],'validation baseline/selected macro-F1',base['macro_f1_all_manifest_classes'],selected['macro_f1_all_manifest_classes'],flush=True)
if __name__=='__main__': main()
