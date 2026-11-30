"""Score a compatible research CSV with a trusted two-branch artifact."""
import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from research.xgb_anomaly_union import XGBAnomalyUnion


def predict(artifact, frame):
    models = artifact.get('models', [])
    if len(models) != 1 or not isinstance(models[0], XGBAnomalyUnion):
        raise ValueError('Expected a two-branch union artifact')
    missing = [name for name in artifact['features'] if name not in frame.columns]
    if missing:
        raise ValueError('Missing required columns: '+', '.join(missing))
    x = frame[artifact['features']].apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan)
    x = artifact['imputer'].transform(x)
    model = models[0]
    supervised, anomaly = model.detector.score_components(x)
    flagged_sup = supervised >= model.supervised_threshold
    flagged_anom = anomaly >= model.anomaly_threshold
    return pd.DataFrame({'row_index': np.arange(len(frame)), 'supervised_score': supervised,
                         'benign_anomaly_rank': anomaly, 'supervised_flag': flagged_sup,
                         'anomaly_flag': flagged_anom, 'review_flag': flagged_sup | flagged_anom})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('artifact'); parser.add_argument('input_csv'); parser.add_argument('output_csv')
    args = parser.parse_args(); out = Path(args.output_csv)
    if out.exists():
        raise FileExistsError('Output already exists')
    artifact = joblib.load(args.artifact)  # Never load an untrusted joblib/pickle.
    predict(artifact, pd.read_csv(args.input_csv, low_memory=False)).to_csv(out, index=False)
    print('Wrote', out, '(research flags, not proof of attack or calibrated probabilities)')


if __name__ == '__main__':
    main()
