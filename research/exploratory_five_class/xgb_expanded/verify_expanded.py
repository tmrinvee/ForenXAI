"""Reproduce frozen validation selection, then describe the previously inspected test.

Run from backend with PYTHONPATH=.; writes only a new audit JSON. This is not
an independent test and does not select or modify the model.
"""
import hashlib
import json
import os
from pathlib import Path
for k in ('OPENBLAS_NUM_THREADS', 'OMP_NUM_THREADS', 'MKL_NUM_THREADS'):
    os.environ.setdefault(k, '1')
import joblib
import numpy as np
import pandas as pd
from research.multiclass_benchmark import metrics

DATA = Path('../research/exploratory_five_class')
PRIOR = DATA/'model_results'
OUT = DATA/'xgb_expanded'
CLASSES = ['Benign','DoS','DDoS','Brute Force','Reconnaissance']
KEYS = ['CaptureID','FlowCSVRow','Label']


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda:f.read(1048576),b''): h.update(b)
    return h.hexdigest()


def check(path, expected):
    if sha(path) != expected: raise ValueError(f'Hash mismatch: {path}')


def same(expected, actual, desc):
    if expected['confusion_matrix'] != actual['confusion_matrix']: raise ValueError(f'{desc} confusion matrix mismatch')
    for key in ['accuracy','macro_f1_all_manifest_classes','benign_as_attack_false_positive_rate']:
        if not np.isclose(expected[key],actual[key],atol=1e-12,rtol=0): raise ValueError(f'{desc} {key} mismatch')


def main():
    output = OUT/'independent_audit.json'
    if output.exists(): raise FileExistsError('Preserve existing audit')
    meta = json.loads((DATA/'candidate_metadata.json').read_text())
    prior = json.loads((PRIOR/'metrics.json').read_text())
    run = json.loads((OUT/'metrics.json').read_text())
    if meta['classes'] != CLASSES or meta['status'] != 'UNVERIFIED_EXPLORATORY_ONLY' or run['test_scored'] is not False:
        raise ValueError('Unexpected data status or selection record')
    files = [DATA/'candidate_flows.csv',PRIOR/'split_assignments.csv',PRIOR/'preprocessor.joblib',PRIOR/'xgboost__original.joblib',Path('research/exploratory_xgboost_expanded.py')]
    for path in files: check(path,run['input_sha256'][str(path) if str(path) in run['input_sha256'] else str(path.resolve())])
    for path,expected in [(files[0],meta['output_sha256']),(files[1],prior['split_assignments_sha256']),(files[2],prior['preprocessor_sha256']),(files[3],prior['models']['xgboost__original']['sha256']),(OUT/'training_rows.csv',run['training_rows_sha256']),(OUT/'selected.joblib',run['selected_model_sha256'])]: check(path,expected)
    # Recompute selection from recorded validation metrics before accessing the test.
    before = run['baseline_validation']
    f1, selected = before['macro_f1_all_manifest_classes'],0
    base_fn = sum(row[0] for row in before['confusion_matrix'][1:])
    for t in run['trials']:
        v=t['validation']; fn=sum(row[0] for row in v['confusion_matrix'][1:])
        eligible=v['benign_predicted_as_attack']<=before['benign_predicted_as_attack'] and fn<=base_fn
        if eligible!=t['eligible'] or fn!=t['attack_predicted_benign']: raise ValueError('Eligibility mismatch')
        if eligible and v['macro_f1_all_manifest_classes']>f1: f1,selected=v['macro_f1_all_manifest_classes'],t['trial']
    if selected!=run['selected_trial'] or not np.isclose(f1,run['selected_validation_macro_f1'],atol=1e-12,rtol=0): raise ValueError('Selection mismatch')
    data=pd.read_csv(files[0],low_memory=False)
    assignment=pd.read_csv(files[1],dtype={'feature_vector_hash64':str})
    keys=pd.read_csv(OUT/'training_rows.csv')
    if any(x.duplicated(KEYS).any() for x in [data,assignment,keys]): raise ValueError('Duplicate keys')
    joined=data.merge(assignment[KEYS+['split','feature_vector_hash64']],on=KEYS,how='left',validate='one_to_one')
    if joined['split'].notna().sum()!=len(assignment): raise ValueError('Missing assignments')
    old_train=joined[joined['split']=='train']; held=joined[joined['split'].isin(['validation','test'])]; pool=joined[joined['split'].isna()]
    extra=[pool[pool.Label==c].sample(n=min(run['max_additional_rows_per_class'],int((pool.Label==c).sum())),random_state=run['seed']) for c in CLASSES]
    expected=pd.concat([old_train[KEYS],*[e[KEYS] for e in extra]],ignore_index=True)
    if not expected.equals(keys): raise ValueError('Training row identities differ from deterministic reconstruction')
    key_overlap=set(map(tuple,keys.to_numpy())) & set(map(tuple,held[KEYS].to_numpy()))
    if key_overlap: raise ValueError('Holdout identity leaked to train')
    train=keys.merge(data,on=KEYS,validate='one_to_one',how='left',indicator=True)
    if (train['_merge']!='both').any() or len(train)!=run['training_count']: raise ValueError('Missing train data')
    if {c:int((train.Label==c).sum()) for c in CLASSES}!=run['training_counts']: raise ValueError('Training counts differ')
    features=meta['feature_order']
    tnum=train[features].apply(pd.to_numeric,errors='raise').replace([np.inf,-np.inf],np.nan)
    hnum=held[features].apply(pd.to_numeric,errors='raise').replace([np.inf,-np.inf],np.nan)
    th=pd.util.hash_pandas_object(tnum,index=False).astype(str)
    hh=pd.util.hash_pandas_object(hnum,index=False).astype(str)
    if not np.array_equal(hh.to_numpy(),held['feature_vector_hash64'].astype(str).to_numpy()): raise ValueError('Holdout feature hash mismatch')
    overlap=set(th)&set(hh)
    if overlap: raise ValueError('Holdout features leaked to train')
    prep=joblib.load(files[2]); original=joblib.load(files[3]); model=joblib.load(OUT/'selected.joblib')
    if prep['feature_order']!=features: raise ValueError('Feature order mismatch')
    results={}
    for part in ['validation','test']:
        mask=held['split'].to_numpy()==part
        x=np.asarray(prep['scaler'].transform(prep['imputer'].transform(hnum.loc[mask])),dtype=np.float32)
        y=np.asarray([CLASSES.index(z) for z in held.loc[mask,'Label']])
        results[part]={'original':metrics(y,original.predict(x),CLASSES),'expanded_selected':metrics(y,model.predict(x),CLASSES)}
        if part=='validation':
            same(before,results[part]['original'],'original validation')
            same(before if selected==0 else next(t['validation'] for t in run['trials'] if t['trial']==selected),results[part]['expanded_selected'],'selected validation')
    out={'warning':'Previously inspected test rows share captures with training; labels and extractor are unverified. Descriptive audit only, not independent performance evidence.',
         'selection_frozen_before_test':True,'selected_trial':selected,'train_count':len(train),'holdout_counts':{p:int((held['split']==p).sum()) for p in ['validation','test']},
         'identity_overlap_count':len(key_overlap),'feature_hash_overlap_count':len(overlap),'training_rows_sha256':sha(OUT/'training_rows.csv'),
         'selected_model_sha256':sha(OUT/'selected.joblib'),'metrics_record_sha256':sha(OUT/'metrics.json'),'audit_script_sha256':sha(__file__),'results':results}
    output.write_text(json.dumps(out,indent=2,allow_nan=False)+'\n')
    print(json.dumps({'selected_trial':selected,'train_count':len(train),'identity_overlap':len(key_overlap),'feature_overlap':len(overlap),
                      'results':{p:{k:{z:v[z] for z in ['accuracy','macro_f1_all_manifest_classes','benign_as_attack_false_positive_rate','confusion_matrix']} for k,v in r.items()} for p,r in results.items()}},indent=2))

if __name__=='__main__': main()
