"""Compare two prespecified XGBoost configurations using training rows only.

Exploratory, within-capture cross-validation only. Not an independent test or
an unbiased evaluation of a configuration previously selected on validation.
Run from backend, without reading or scoring held-out validation/test rows.
"""
import argparse
import hashlib
import json
import os
import platform
from pathlib import Path

for name in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'):
    os.environ.setdefault(name, '1')
import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.impute import SimpleImputer
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier
from research.multiclass_benchmark import metrics

CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
CONFIGS = {
    'original': {'n_estimators': 32, 'max_depth': 4, 'learning_rate': .1},
    'previous_validation_selected': {'n_estimators': 128, 'max_depth': 5, 'learning_rate': .08,
        'subsample': .85, 'colsample_bytree': .85},
}
WARNING = ('EXPLORATORY ONLY: labels are unverified; a defective extractor was used; '
           'cross-validation folds share captures and do not measure generalization to new sessions. '
           'The modified configuration was previously chosen using the validation set. '
           'Benign support is small and class proportions are artificially sampled.')


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data-dir', type=Path, required=True)
    p.add_argument('--prior', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.output.exists() and any(a.output.iterdir()):
        raise FileExistsError('Output must be new or empty')
    data_path = a.data_dir / 'candidate_flows.csv'
    meta_path = a.data_dir / 'candidate_metadata.json'
    split_path = a.prior / 'split_assignments.csv'
    prior_metrics = json.loads((a.prior / 'metrics.json').read_text())
    meta = json.loads(meta_path.read_text())
    if meta['status'] != 'UNVERIFIED_EXPLORATORY_ONLY' or meta['classes'] != CLASSES:
        raise ValueError('Unexpected class order or status')
    if sha256(data_path) != meta['output_sha256'] or sha256(split_path) != prior_metrics['split_assignments_sha256']:
        raise ValueError('Input hash mismatch')
    assignment = pd.read_csv(split_path)
    assignment = assignment.loc[assignment['split'] == 'train'].copy()
    data = pd.read_csv(data_path, low_memory=False)
    keys = ['CaptureID', 'FlowCSVRow', 'Label']
    if assignment.duplicated(keys).any() or data.duplicated(keys).any():
        raise ValueError('Non-unique input row keys')
    rows = assignment.merge(data, on=keys, how='left', validate='one_to_one', indicator=True)
    if (rows['_merge'] != 'both').any() or len(rows) != len(assignment):
        raise ValueError('Input records do not match split')
    features = meta['feature_order']
    x = rows[features].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
    groups = pd.util.hash_pandas_object(x, index=False).astype(str)
    if not (groups == rows['feature_vector_hash64'].astype(str)).all():
        raise ValueError('Feature groups do not match split')
    y = np.array([CLASSES.index(label) for label in rows['Label']])
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=20261129)
    results = []
    fold_assignments = []
    for fold, (train, val) in enumerate(folds.split(x, y, groups), 1):
        if set(groups.iloc[train]) & set(groups.iloc[val]):
            raise ValueError('Duplicate feature vector crossed folds')
        if set(y[train]) != set(range(5)) or set(y[val]) != set(range(5)):
            raise ValueError(f'Fold {fold} lacks classes')
        imputer = SimpleImputer(strategy='median', keep_empty_features=True)
        scaler = StandardScaler()
        x_train = np.asarray(scaler.fit_transform(imputer.fit_transform(x.iloc[train])), dtype=np.float32)
        x_val = np.asarray(scaler.transform(imputer.transform(x.iloc[val])), dtype=np.float32)
        part = rows.iloc[val][keys].copy()
        part['feature_vector_hash64'] = groups.iloc[val].to_numpy()
        part['fold'] = fold
        fold_assignments.append(part)
        for name, config in CONFIGS.items():
            model = XGBClassifier(**config, objective='multi:softprob', num_class=len(CLASSES),
                eval_metric='mlogloss', tree_method='hist', n_jobs=1, random_state=42)
            model.fit(x_train, y[train])
            scores = metrics(y[val], model.predict(x_val), CLASSES)
            results.append({'fold': fold, 'model': name, 'train_rows': len(train), 'validation_rows': len(val), **scores})
            print(f'{fold} {name}: macro-F1 {scores["macro_f1_all_manifest_classes"]:.6f}; '
                  f'FPR {scores["benign_as_attack_false_positive_rate"]:.6f} '
                  f'(n={scores["benign_support"]})', flush=True)
    a.output.mkdir(parents=True, exist_ok=True)
    pd.concat(fold_assignments).to_csv(a.output / 'fold_assignments.csv', index=False)
    fields = ['macro_f1_all_manifest_classes', 'accuracy', 'benign_as_attack_false_positive_rate']
    summary = {}
    for model in CONFIGS:
        vals = [r for r in results if r['model'] == model]
        summary[model] = {field: {'mean': float(np.mean([r[field] for r in vals])),
                                  'sd_across_folds': float(np.std([r[field] for r in vals], ddof=1))}
                          for field in fields}
    output = {'warning': WARNING, 'purpose': 'Prespecified comparison of earlier validation-selected configuration and original baseline',
        'selection_caveat': 'Both configurations and analysis were chosen after earlier validation and test inspection. Results are descriptive.',
        'fold_method': '5-fold StratifiedGroupKFold over original training rows, group exact feature hash; fixed seed 20261129',
        'preprocessing': 'Median imputer and standard scaler fit independently in each fold using only that fold training rows',
        'heldout_rows_scored': False, 'class_order': CLASSES, 'configurations': CONFIGS,
        'rows': len(rows), 'train_class_counts': rows['Label'].value_counts().to_dict(),
        'fold_results': results, 'summary': summary, 'dataset_sha256': sha256(data_path),
        'source_split_sha256': sha256(split_path), 'fold_assignments_sha256': sha256(a.output / 'fold_assignments.csv'),
        'script_sha256': sha256(__file__), 'versions': {'python': platform.python_version(),
        'pandas': pd.__version__, 'numpy': np.__version__, 'scikit_learn': sklearn.__version__, 'xgboost': xgboost.__version__}}
    (a.output / 'metrics.json').write_text(json.dumps(output, indent=2, allow_nan=False) + '\n')
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == '__main__':
    main()
