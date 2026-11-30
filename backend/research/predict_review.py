"""Generate experimental review priorities for a compatible research CSV."""
import argparse
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from research.review_budget import triage


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('artifact',help='Trusted .joblib artifact produced by review_budget')
    p.add_argument('input_csv');p.add_argument('output_csv')
    a=p.parse_args();output=Path(a.output_csv)
    if output.exists():raise FileExistsError(f'Output already exists: {output}')
    artifact=joblib.load(a.artifact)  # Only load trusted research artifacts.
    frame=pd.read_csv(a.input_csv,low_memory=False)
    score,priority=triage(artifact,frame)
    pd.DataFrame({'row_index':np.arange(len(frame)), 'triage_score':score, 'priority':priority}).to_csv(output,index=False)
    print('Wrote',output)
if __name__=='__main__':main()
