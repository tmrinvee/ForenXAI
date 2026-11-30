"""Exploratory nested, exact-vector-grouped CV on previously inspected development data.

This does not read the existing held-out test partition. It does not establish
capture independence or evaluate the desktop model. The protocol must be saved
before training. Run from repository root with backend/.venv/bin/python.
"""
from __future__ import annotations
import hashlib
import json
import platform
import time
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / 'backend/research/runs/trustlab_multiclass_sample_v2'
OUT = ROOT / 'backend/research/runs/trustlab_nested_cv_v1'
MANIFEST = ROOT / 'research/historical_16_class_manifest.json'
SEED = 20261126
CANDIDATES = {
    'random_forest': [
        {'n_estimators': 80, 'min_samples_leaf': 3},
        {'n_estimators': 160, 'min_samples_leaf': 1},
        {'n_estimators': 160, 'min_samples_leaf': 3},
    ],
    'xgboost': [
        {'n_estimators': 80, 'max_depth': 4, 'learning_rate': 0.1},
        {'n_estimators': 160, 'max_depth': 6, 'learning_rate': 0.05},
        {'n_estimators': 160, 'max_depth': 4, 'learning_rate': 0.05},
    ],
}

def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

def dump(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2, allow_nan=False) + '\n')

def fit_predict(family, config, xtrain, ytrain, xvalid, nclasses):
    # Preprocessing is fit separately for each inner or outer training fold.
    imputer = SimpleImputer(strategy='median', keep_empty_features=True)
    scaler = StandardScaler()
    tr = scaler.fit_transform(imputer.fit_transform(xtrain)).astype(np.float32)
    va = scaler.transform(imputer.transform(xvalid)).astype(np.float32)
    if family == 'random_forest':
        model = RandomForestClassifier(**config, n_jobs=1, random_state=SEED)
    else:
        model = XGBClassifier(**config, objective='multi:softprob', num_class=nclasses,
                              tree_method='hist', eval_metric='mlogloss', n_jobs=1,
                              random_state=SEED)
    model.fit(tr, ytrain)
    return np.asarray(model.predict(va), dtype=int)

def main():
    OUT.mkdir(parents=True, exist_ok=False)
    manifest = json.loads(MANIFEST.read_text())
    features, classes = manifest['feature_order'], manifest['classes']
    paths = [DATA / 'train.pkl', DATA / 'validation.pkl']
    protocol = {'purpose': 'Exploratory comparison of RF and XGBoost with equal candidate counts',
        'data': {p.name: sha(p) for p in paths}, 'model_manifest_sha256': sha(MANIFEST),
        'excluded': 'Previously inspected test.pkl is not used.', 'seed': SEED,
        'outer': '3-fold StratifiedGroupKFold, exact 74-feature vectors grouped',
        'inner': '2-fold StratifiedGroupKFold on outer training data; choose highest mean macro-F1',
        'candidate_order_tiebreak': 'first listed', 'candidates': CANDIDATES,
        'metric': 'macro-F1 over all 16 manifest classes',
        'limitations': 'Development data inspected previously; feature-vector groups do not establish session or capture independence; classes capped; labels and feature semantics not independently verified; model candidate spaces differ even with equal counts.',
        'versions': {'python': platform.python_version(), 'sklearn': sklearn.__version__, 'xgboost': xgboost.__version__}}
    dump('protocol.json', protocol)
    frames = [pd.read_pickle(p) for p in paths]
    data = pd.concat(frames, ignore_index=True)
    x = data[features].apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan)
    y = data['Label'].map({label: i for i, label in enumerate(classes)}).to_numpy()
    if pd.isna(y).any():
        raise ValueError('Unexpected label')
    y = y.astype(int)
    # Hashing is used only to assign duplicate vectors together, never as a feature.
    groups = pd.util.hash_pandas_object(x, index=False).to_numpy()
    all_labels = np.arange(len(classes))
    outer = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=SEED)
    rows = []
    for fold, (tr, te) in enumerate(outer.split(x, y, groups), 1):
        if np.intersect1d(groups[tr], groups[te]).size:
            raise ValueError('Outer group overlap')
        inner = StratifiedGroupKFold(n_splits=2, shuffle=True, random_state=SEED + fold)
        splits = list(inner.split(x.iloc[tr], y[tr], groups[tr]))
        for family, choices in CANDIDATES.items():
            scores = []
            for idx, cfg in enumerate(choices):
                sub = []
                start = time.monotonic()
                for itr, iv in splits:
                    a, b = tr[itr], tr[iv]
                    if np.intersect1d(groups[a], groups[b]).size:
                        raise ValueError('Inner group overlap')
                    pred = fit_predict(family, cfg, x.iloc[a], y[a], x.iloc[b], len(classes))
                    sub.append(float(f1_score(y[b], pred, labels=all_labels, average='macro', zero_division=0)))
                scores.append(sub)
                print(f'outer={fold} family={family} candidate={idx} inner={np.mean(sub):.6f} seconds={time.monotonic()-start:.1f}', flush=True)
            best = int(np.argmax(np.mean(scores, axis=1)))
            pred = fit_predict(family, choices[best], x.iloc[tr], y[tr], x.iloc[te], len(classes))
            benign = y[te] == classes.index('Benign')
            fp = int(np.sum(pred[benign] != classes.index('Benign')))
            row = {'fold': fold, 'family': family, 'train_rows': len(tr), 'validation_rows': len(te),
                   'candidate_inner_macro_f1': scores, 'selected_index': best,
                   'selected_config': choices[best],
                   'outer_macro_f1': float(f1_score(y[te], pred, labels=all_labels, average='macro', zero_division=0)),
                   'benign_fp': fp, 'benign_support': int(benign.sum()),
                   'benign_fpr': fp / int(benign.sum()) if benign.any() else None,
                   'classes_missing_in_outer_test': [classes[i] for i in all_labels if i not in y[te]]}
            rows.append(row)
            dump('partial_results.json', rows)
            print(f'outer={fold} family={family} selected={best} outer_f1={row["outer_macro_f1"]:.6f} benign_fpr={row["benign_fpr"]:.6f}', flush=True)
    dump('results.json', {'protocol_sha256': sha(OUT / 'protocol.json'), 'folds': rows})

if __name__ == '__main__':
    main()
