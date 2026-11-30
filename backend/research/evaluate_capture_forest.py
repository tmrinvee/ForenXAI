"""Compare tree split criteria on previously-used development captures only."""
import argparse
import hashlib
import json
from pathlib import Path
import time
import joblib
from sklearn.impute import SimpleImputer
from research.capture_forest import CaptureForest
from research.training_experiment import FEATURES, load_prepared, metrics


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data',default='research/runs/cse_exploratory')
    parser.add_argument('--output',default='research/runs/capture_forest_development')
    args=parser.parse_args(); source=Path(args.data);out=Path(args.output)
    if out.exists() and any(out.iterdir()): raise FileExistsError('Output must be empty; use another directory')
    out.mkdir(parents=True,exist_ok=True)
    train=load_prepared(source,'train'); val=load_prepared(source,'validation')
    imputer=SimpleImputer(strategy='median',keep_empty_features=True)
    x=imputer.fit_transform(train[FEATURES]); xv=imputer.transform(val[FEATURES])
    scores={}
    for name,penalties in [('pooled_gini',(0.,0.)),('variance_only',(.5,0.)),('capture_aware',(.5,.02))]:
        print('Training:',name,flush=True)
        model=CaptureForest(variance_penalty=penalties[0],support_penalty=penalties[1])
        started=time.perf_counter();model.fit(x,train.target,train.capture);elapsed=time.perf_counter()-started
        started=time.perf_counter();p=model.predict_proba(xv)[:,1];predict_time=time.perf_counter()-started
        scores[name]={'training_seconds':elapsed,'validation':metrics(val.target,p,val.capture,predict_time),
                      'splits':model.split_count_,'splits_with_capture_support':model.supported_split_count_}
        joblib.dump({'imputer':imputer,'model':model,'features':FEATURES},out/(name+'.joblib'))
    source_hashes={name:hashlib.sha256((source/name).read_bytes()).hexdigest() for name in ('train.pkl','validation.pkl')}
    result={'purpose':'development comparison; this validation data has been used previously',
            'config':{'trees':12,'max_depth':5,'min_leaf':20,'candidate_thresholds':7,'seed':42,
                      'variance_penalty':.5,'support_penalty':.02,'min_class_per_capture':5,
                      'min_branch_per_capture':5},'source_sha256':source_hashes,'results':scores,
            'limitations':'Close prior work includes Invariant Random Forest. Capture groups are dataset days; '
                          'penalties are exploratory heuristics and do not guarantee generalization. '
                          'Both validation and earlier test captures have been examined; use fresh external data.'}
    (out/'development_results.json').write_text(json.dumps(result,indent=2,allow_nan=False))
    print('Saved:',out,flush=True)
if __name__=='__main__':main()
