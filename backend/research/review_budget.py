"""Development-only review-budget policy; not automatic benign verification."""
import argparse
import json
from pathlib import Path
import joblib
import numpy as np
from research.anomaly_triage import predict_components
from research.predict_capture_forest import predict
from research.training_experiment import load_prepared


def score_artifact(artifact,frame):
    if 'anomaly' in artifact:
        return predict_components(artifact,frame)[2]
    return predict(artifact,frame)['attack_score'].to_numpy()


def budget_threshold(scores, fraction):
    scores=np.asarray(scores,dtype=float)
    if not 0<=fraction<=1 or len(scores)==0 or not np.isfinite(scores).all():
        raise ValueError('Expected nonempty finite scores and a fraction between zero and one')
    # Select a score threshold with <= budget, even when tied scores straddle it.
    choices=np.r_[np.unique(scores),np.nextafter(scores.max(),np.inf)]
    maximum=int(np.floor(len(scores)*fraction))
    for threshold in choices:
        if np.count_nonzero(scores>=threshold)<=maximum:return float(threshold)
    raise RuntimeError('No feasible threshold')


def triage(artifact,frame):
    scores=score_artifact(artifact,frame)
    tier=np.where(scores>=artifact['threshold'],'high_priority',
                  np.where(scores>=artifact['review_threshold'],'needs_review','lower_priority'))
    return scores,tier


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='research/runs/cse_exploratory')
    p.add_argument('--output',default='research/runs/review_budget_development')
    p.add_argument('--budget',type=float,default=.2)
    a=p.parse_args();out=Path(a.output)
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    val=load_prepared(Path(a.data),'validation')
    candidates={
        'supervised': 'research/runs/capture_forest_tuning/aware_d5.joblib',
        'anomaly_fusion':'research/runs/anomaly_triage_development/selected.joblib',
        'stratified':'research/runs/stratified_development/capture_aware.joblib'}
    records=[]
    for name,path in candidates.items():
        artifact=joblib.load(path);score=score_artifact(artifact,val)
        low=budget_threshold(score,a.budget)
        # Existing high-priority alerts must fit inside the requested budget.
        if np.count_nonzero(score>=artifact['threshold']) > int(np.floor(len(score)*a.budget)):
            raise ValueError(f'{name}: high-priority alerts exceed requested review budget')
        low=min(low,artifact['threshold'])
        artifact['review_threshold']=low
        score,tier=triage(artifact,val)
        flagged=tier!='lower_priority';y=val.target.to_numpy();groups=val.capture.to_numpy()
        reviewed=int(flagged.sum());attacks=int((y==1).sum());detected=int((flagged&(y==1)).sum())
        per={}
        for group in np.unique(groups):
            mask=groups==group;pos=mask&(y==1);neg=mask&(y==0)
            per[str(group)]={'rows':int(mask.sum()),'review_fraction':float(flagged[mask].mean()),
                 'attack_recall':float(flagged[pos].mean()) if pos.any() else None,
                 'benign_review_fraction':float(flagged[neg].mean()) if neg.any() else None}
        records.append({'name':name,'high_priority_threshold':float(artifact['threshold']),
                'review_threshold':low,'reviewed_count':reviewed,'review_fraction':reviewed/len(y),
                'attack_recall':detected/attacks if attacks else None,'attacks_reviewed':detected,
                'attacks_total':attacks,'benign_reviewed':int((flagged&(y==0)).sum()),'per_capture':per})
        joblib.dump(artifact,out/(name+'.joblib'))
    (out/'results.json').write_text(json.dumps({'scope':'Already-used development validation only; no independent test.',
       'budget':a.budget,'warning':'Budget threshold is set on this same validation distribution and may not transfer. Lower priority does not mean benign or safe.',
       'records':records},indent=2,allow_nan=False))
    for r in records:print(r['name'],'review',round(r['review_fraction'],3),'attack recall',round(r['attack_recall'],3),flush=True)
if __name__=='__main__':main()
