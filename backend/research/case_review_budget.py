"""Apply a deterministic review cap to a complete case, not a safety guarantee."""
import argparse
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from research.review_budget import score_artifact


def select_top_budget(scores, fraction):
    values=np.asarray(scores,dtype=float)
    if values.ndim!=1 or not np.isfinite(values).all():raise ValueError('Scores must be a finite 1-D array')
    if not 0<=fraction<=1:raise ValueError('Review fraction must be between zero and one')
    k=int(np.floor(len(values)*fraction))
    # Stable input-row order provides a deterministic tie-break, not extra evidence.
    order=np.lexsort((np.arange(len(values)),-values))
    selected=np.zeros(len(values),dtype=bool);selected[order[:k]]=True
    return selected


def prioritize(artifact,frame,fraction):
    scores=score_artifact(artifact,frame)
    selected=select_top_budget(scores,fraction)
    # Capacity wins if more high-priority findings exist than the budget.
    priority=np.where(selected & (scores>=artifact['threshold']),'high_priority',
                      np.where(selected,'needs_review','not_selected_for_review'))
    return pd.DataFrame({'row_index':np.arange(len(scores)), 'triage_score':scores, 'priority':priority})


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('artifact',help='Trusted review artifact')
    p.add_argument('input_csv');p.add_argument('output_csv')
    p.add_argument('--fraction',type=float,default=.2,help='Maximum fraction of case rows to select')
    a=p.parse_args();output=Path(a.output_csv)
    if output.exists():raise FileExistsError(f'Output already exists: {output}')
    artifact=joblib.load(a.artifact) # Pickle can execute code: only use trusted artifacts.
    frame=pd.read_csv(a.input_csv,low_memory=False)
    if frame.empty:raise ValueError('Input case is empty')
    result=prioritize(artifact,frame,a.fraction)
    result.to_csv(output,index=False)
    print(f'Selected {(result.priority!="not_selected_for_review").sum()} of {len(result)} rows. '
          'Unselected rows are not proven benign.')
if __name__=='__main__':main()
