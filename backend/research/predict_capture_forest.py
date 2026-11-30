"""Score a compatible research CSV using a trusted saved tuning artifact."""
import argparse
from pathlib import Path
import joblib
import numpy as np
import pandas as pd


def predict(artifact, frame):
    features=artifact['features']
    missing=[name for name in features if name not in frame.columns]
    if missing:raise ValueError('Missing required columns: '+', '.join(missing))
    if artifact['threshold'] is None:raise ValueError('Artifact has no valid validation threshold')
    x=frame[features].apply(pd.to_numeric,errors='coerce').replace([np.inf,-np.inf],np.nan)
    x=artifact['imputer'].transform(x)
    p=np.mean([model.predict_proba(x)[:,1] for model in artifact['models']],axis=0)
    return pd.DataFrame({'row_index':np.arange(len(frame)), 'attack_score':p,
                         'prediction':np.where(p>=artifact['threshold'],'attack','benign')})


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('artifact',help='Trusted .joblib file produced by tune_capture_forest')
    p.add_argument('input_csv');p.add_argument('output_csv')
    args=p.parse_args()
    output=Path(args.output_csv)
    if output.exists():raise FileExistsError(f'Output already exists: {output}')
    artifact=joblib.load(args.artifact)  # Never load untrusted pickle/joblib files.
    frame=pd.read_csv(args.input_csv,low_memory=False)
    predict(artifact,frame).to_csv(output,index=False)
    print('Wrote',output)
if __name__=='__main__':main()
