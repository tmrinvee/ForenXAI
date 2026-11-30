"""Compare an approximate IRF baseline with the capture forest on reused development data."""
import argparse
import hashlib
import json
from pathlib import Path
import time
import joblib
from sklearn.impute import SimpleImputer
from research.irf_reference import IRFReference
from research.training_experiment import FEATURES, load_prepared, metrics


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='research/runs/cse_exploratory')
    p.add_argument('--output',default='research/runs/irf_development')
    p.add_argument('--weights',type=float,nargs='+',default=[1.,5.])
    p.add_argument('--seeds',type=int,nargs='+',default=[42,73,101])
    a=p.parse_args();out=Path(a.output);source=Path(a.data)
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    train=load_prepared(source,'train');val=load_prepared(source,'validation')
    imp=SimpleImputer(strategy='median',keep_empty_features=True)
    x=imp.fit_transform(train[FEATURES]);xv=imp.transform(val[FEATURES]);results=[]
    for weight in a.weights:
        for seed in a.seeds:
            print('Approximate IRF: penalty',weight,'seed',seed,flush=True)
            model=IRFReference(penalty_weight=weight,seed=seed)
            start=time.perf_counter();model.fit(x,train.target,train.capture);duration=time.perf_counter()-start
            start=time.perf_counter();score=model.predict_proba(xv)[:,1];elapsed=time.perf_counter()-start
            results.append({'penalty_weight':weight,'seed':seed,'training_seconds':duration,'splits':model.split_count_,
                            'validation':metrics(val.target,score,val.capture,elapsed)})
            joblib.dump({'model':model,'imputer':imp,'features':FEATURES},out/f'irf-{weight}-{seed}.joblib')
    report={'scope':'Reused development validation, not independent. Approximation, not authors code or validated reproduction.',
            'reference':'https://doi.org/10.1609/aaai.v38i12.29283','differences':'Quantile candidate thresholds and minimum leaf size from our prototype; no author-code validation.',
            'train_sha256':hashlib.sha256((source/'train.pkl').read_bytes()).hexdigest(),
            'validation_sha256':hashlib.sha256((source/'validation.pkl').read_bytes()).hexdigest(),
            'results':results}
    (out/'results.json').write_text(json.dumps(report,indent=2,allow_nan=False))
    print('Saved',out,flush=True)
if __name__=='__main__':main()
