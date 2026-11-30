"""Development-only combination of supervised forest and benign anomaly scores."""
import argparse
import hashlib
import json
from pathlib import Path
import time
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from research.training_experiment import FEATURES, load_prepared, metrics

MAX_CAPTURE_FPR=.05
ALPHAS=(0., .25, .5, .75, 1.)


def rank_score(reference, raw):
    """Training-benign empirical rank; not a calibrated probability or p-value."""
    reference=np.asarray(reference, dtype=float)
    if reference.ndim!=1 or len(reference)==0 or not np.isfinite(reference).all() or np.any(reference[1:]<reference[:-1]):
        raise ValueError('reference must contain sorted, finite training scores')
    return np.searchsorted(reference,np.asarray(raw),side='right')/len(reference)


def evaluate_threshold(y,score,groups,threshold):
    return metrics(y, np.asarray(score), groups, 0., threshold=threshold)


def select_threshold(y,score,groups,limit=MAX_CAPTURE_FPR):
    """Maximize development macro-F1, constrain FPR on each benign capture."""
    score=np.asarray(score, dtype=float)
    if len(score)==0 or not np.isfinite(score).all():raise ValueError('Need finite nonempty scores')
    # Include every distinct prediction operating point, including no alerts.
    thresholds=np.r_[np.unique(score), np.nextafter(score.max(), np.inf)]
    y=np.asarray(y);groups=np.asarray(groups)
    benign_groups=[g for g in np.unique(groups) if np.any((groups==g)&(y==0))]
    if not benign_groups: raise ValueError('No benign validation observations')
    # Vectorized confusion counts make exact threshold evaluation inexpensive.
    best=None
    for threshold in thresholds:
        predicted=score>=threshold
        fprs=[np.mean(predicted[(groups==g)&(y==0)]) for g in benign_groups]
        if max(fprs)>limit:continue
        tp=np.sum(predicted & (y==1));fp=np.sum(predicted & (y==0));fn=np.sum(~predicted & (y==1));tn=np.sum(~predicted & (y==0))
        f1p=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else 0.
        f1n=2*tn/(2*tn+fp+fn) if 2*tn+fp+fn else 0.
        value=(f1p+f1n)/2
        candidate=(value,threshold)
        if best is None or candidate>best:best=candidate
    if best is None:return None
    return float(best[1])


def predict_components(artifact, frame):
    missing=[c for c in artifact['features'] if c not in frame.columns]
    if missing:raise ValueError('Missing required columns: '+', '.join(missing))
    import pandas as pd
    data=frame[artifact['features']].apply(pd.to_numeric,errors='coerce').replace([np.inf,-np.inf],np.nan)
    x=artifact['imputer'].transform(data)
    supervised=np.mean([m.predict_proba(x)[:,1] for m in artifact['models']],axis=0)
    raw=-artifact['anomaly'].score_samples(x)
    anomaly=rank_score(artifact['benign_reference'],raw)
    score=artifact['alpha']*supervised+(1-artifact['alpha'])*anomaly
    return supervised, anomaly, score


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='research/runs/cse_exploratory')
    p.add_argument('--forest',default='research/runs/capture_forest_tuning/aware_d5.joblib')
    p.add_argument('--output',default='research/runs/anomaly_triage_development')
    args=p.parse_args();source=Path(args.data);out=Path(args.output)
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    train=load_prepared(source,'train');val=load_prepared(source,'validation')
    forest=joblib.load(args.forest) # Only trusted research artifacts.
    if forest['features'] != FEATURES:raise ValueError('Unexpected forest feature schema')
    xtrain=forest['imputer'].transform(train[FEATURES]);xval=forest['imputer'].transform(val[FEATURES])
    normal=xtrain[train.target.to_numpy()==0]
    if len(normal)<2:raise ValueError('Not enough benign training samples')
    records=[]; artifacts=[]
    supervised=np.mean([m.predict_proba(xval)[:,1] for m in forest['models']],axis=0)
    for seed in (42,73,101):
        print('Training benign Isolation Forest:',seed,flush=True)
        detector=IsolationForest(n_estimators=128,max_samples=min(512,len(normal)),n_jobs=1,random_state=seed)
        start=time.perf_counter();detector.fit(normal);elapsed=time.perf_counter()-start
        reference=np.sort(-detector.score_samples(normal))
        anomaly=rank_score(reference,-detector.score_samples(xval))
        for alpha in ALPHAS:
            score=alpha*supervised+(1-alpha)*anomaly
            threshold=select_threshold(val.target,score,val.capture)
            result=evaluate_threshold(val.target,score,val.capture,threshold) if threshold is not None else None
            record={'seed':seed,'supervised_weight':alpha,'threshold':threshold,
                    'validation':result,'anomaly_training_seconds':elapsed}
            records.append(record)
            artifacts.append({'features':FEATURES,'imputer':forest['imputer'],'models':forest['models'],
                'anomaly':detector,'benign_reference':reference,'alpha':alpha,'threshold':threshold,
                'limits':'Development-only binary triage. Scores are not calibrated probabilities; no unknown-attack guarantee.'})
    candidates=[i for i,r in enumerate(records) if r['threshold'] is not None]
    if not candidates: raise ValueError('No feasible per-capture-FPR threshold')
    best=max(candidates,key=lambda i:(records[i]['validation']['macro_f1'],records[i]['validation']['attack_recall'] or 0))
    result={'scope':'Development only: prior validation repeatedly used for selection; no independent test evaluated.',
            'selection_rule':'Highest macro-F1 subject to <= 5% FPR in each validation capture containing benign flows.',
            'warning':'Anomaly percentile is an empirical rank against in-sample training benign scores, not a calibrated probability, p-value, or proof of an unknown attack.',
            'supervised_artifact_sha256':hashlib.sha256(Path(args.forest).read_bytes()).hexdigest(),
            'data_sha256':{k:hashlib.sha256((source/(k+'.pkl')).read_bytes()).hexdigest() for k in ('train','validation')},
            'chosen_index':best,'records':records}
    joblib.dump(artifacts[best],out/'selected.joblib')
    (out/'results.json').write_text(json.dumps(result,indent=2,allow_nan=False))
    print('Selected:',records[best]['seed'],records[best]['supervised_weight'],flush=True)

if __name__=='__main__':main()
