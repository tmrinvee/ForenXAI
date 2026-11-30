"""Select separate supervised and anomaly review quotas for a complete case."""
import argparse
from pathlib import Path
import joblib
import numpy as np
import pandas as pd

from research.case_review_budget import select_top_budget


def select_diverse_review(supervised, anomaly, supervised_fraction=.1, anomaly_fraction=.1):
    supervised = np.asarray(supervised, dtype=float); anomaly = np.asarray(anomaly, dtype=float)
    if supervised.ndim != 1 or supervised.shape != anomaly.shape:
        raise ValueError('Expected aligned one-dimensional case scores')
    if not (0 <= supervised_fraction <= 1 and 0 <= anomaly_fraction <= 1
            and supervised_fraction + anomaly_fraction <= 1):
        raise ValueError('Review fractions must be nonnegative and sum to at most one')
    a = select_top_budget(supervised, supervised_fraction)
    b = select_top_budget(anomaly, anomaly_fraction)
    return a, b, a | b


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('artifact'); parser.add_argument('input_csv'); parser.add_argument('output_csv')
    parser.add_argument('--supervised-fraction', type=float, default=.1)
    parser.add_argument('--anomaly-fraction', type=float, default=.1)
    args = parser.parse_args(); out = Path(args.output_csv)
    if out.exists(): raise FileExistsError('Output already exists')
    artifact = joblib.load(args.artifact)  # Load only trusted joblib files.
    frame = pd.read_csv(args.input_csv, low_memory=False)
    missing = [key for key in artifact['features'] if key not in frame]
    if missing: raise ValueError('Missing required columns: '+', '.join(missing))
    if frame.empty: raise ValueError('A complete nonempty case is required')
    x = frame[artifact['features']].apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan)
    x = artifact['imputer'].transform(x)
    supervised, anomaly = artifact['models'][0].score_components(x)
    a, b, selected = select_diverse_review(supervised, anomaly, args.supervised_fraction, args.anomaly_fraction)
    pd.DataFrame({'row_index': np.arange(len(frame)), 'supervised_score': supervised,
                  'benign_anomaly_rank': anomaly, 'selected_by_supervised': a,
                  'selected_by_anomaly': b, 'selected_for_review': selected}).to_csv(out, index=False)
    print('Selected', int(selected.sum()), 'of', len(frame), 'rows; unselected does not mean benign.')


if __name__ == '__main__': main()
