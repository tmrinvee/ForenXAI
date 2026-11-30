"""Explain the saved exploratory five-class XGBoost, not a validated deployment model."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import xgboost

CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
KEYS = ['CaptureID', 'FlowCSVRow', 'Label']
WARNING = ('Exploratory only: unverified labels and extractor; validation flows share captures with training. '
           'Explanations are not verified forensic findings, evidence of causation, or generalization.')


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def verify_explanations(values, base, margins, probabilities, prediction, tolerance=5e-5):
    """Check reconstruction of every raw class margin and its softmax probability."""
    if values.ndim != 3 or values.shape[2] != len(CLASSES):
        raise ValueError(f'Unexpected SHAP values shape: {values.shape}')
    if base.shape != margins.shape or margins.shape != probabilities.shape or margins.shape != (len(values), len(CLASSES)):
        raise ValueError('Unexpected base, margin, or probability shape')
    if not all(np.isfinite(a).all() for a in (values, base, margins, probabilities)):
        raise ValueError('Non-finite SHAP values or model outputs')
    reconstructed = base + values.sum(axis=1)
    margin_error = float(np.max(np.abs(reconstructed - margins)))
    if not np.allclose(reconstructed, margins, rtol=5e-4, atol=tolerance):
        raise ValueError(f'TreeSHAP margin additivity failed: {margin_error}')
    shifted = reconstructed - reconstructed.max(axis=1, keepdims=True)
    exps = np.exp(shifted)
    restored = exps / exps.sum(axis=1, keepdims=True)
    prob_error = float(np.max(np.abs(restored - probabilities)))
    if not np.allclose(restored, probabilities, rtol=5e-4, atol=tolerance):
        raise ValueError(f'Softmax probabilities do not match model: {prob_error}')
    if not np.array_equal(probabilities.argmax(axis=1), prediction):
        raise ValueError('Predicted class and largest model probability differ')
    return margin_error, prob_error


def explain(data_dir, output, sample_size=1024, seed=42, trust_local_artifacts=False):
    if not trust_local_artifacts:
        raise ValueError('Trusted local joblib artifacts required; loading joblib can execute code')
    if sample_size < 1:
        raise ValueError('Sample size must be positive')
    data_dir, output = Path(data_dir), Path(output)
    if output.exists():
        raise FileExistsError('Output must be a new directory')
    prior, expanded = data_dir / 'model_results', data_dir / 'xgb_expanded'
    metadata_path = data_dir / 'candidate_metadata.json'
    meta = json.loads(metadata_path.read_text())
    old = json.loads((prior / 'metrics.json').read_text())
    run = json.loads((expanded / 'metrics.json').read_text())
    data_path, split_path = data_dir / 'candidate_flows.csv', prior / 'split_assignments.csv'
    pre_path, model_path = prior / 'preprocessor.joblib', expanded / 'selected.joblib'
    checks = [(data_path, meta['output_sha256']), (metadata_path, old['metadata_sha256']),
              (split_path, old['split_assignments_sha256']), (pre_path, old['preprocessor_sha256']),
              (model_path, run['selected_model_sha256'])]
    for path, expected in checks:
        if sha256(path) != expected:
            raise ValueError(f'Hash mismatch: {path}')
    if meta['status'] != 'UNVERIFIED_EXPLORATORY_ONLY' or meta['classes'] != CLASSES:
        raise ValueError('Unexpected candidate status or class order')
    features = meta['feature_order']
    data = pd.read_csv(data_path, low_memory=False)
    assignments = pd.read_csv(split_path, dtype={'feature_vector_hash64': str})
    if data.duplicated(KEYS).any() or assignments.duplicated(KEYS).any():
        raise ValueError('Duplicate flow identities')
    val = assignments.loc[assignments['split'] == 'validation', KEYS]
    frame = val.merge(data, on=KEYS, how='left', validate='one_to_one', indicator=True)
    if (frame['_merge'] != 'both').any() or len(frame) == 0:
        raise ValueError('Missing validation rows')
    indices = np.sort(np.random.default_rng(seed).choice(len(frame), min(sample_size, len(frame)), replace=False))
    sample = frame.iloc[indices].copy()
    numeric = sample[features].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
    prep = joblib.load(pre_path)  # Explicit opt-in to trusted local artifacts above.
    model = joblib.load(model_path)
    if prep['feature_order'] != features or model.n_features_in_ != len(features):
        raise ValueError('Feature ordering or count differs from training')
    if not np.array_equal(model.classes_, np.arange(len(CLASSES))):
        raise ValueError('Model class order differs from metadata')
    x = np.asarray(prep['scaler'].transform(prep['imputer'].transform(numeric)), dtype=np.float32)
    if x.shape != (len(sample), len(features)) or not np.isfinite(x).all():
        raise ValueError('Unexpected preprocessing output')
    prediction = np.asarray(model.predict(x), dtype=int)
    margins = np.asarray(model.predict(x, output_margin=True))
    probabilities = np.asarray(model.predict_proba(x))
    import shap
    explanation = shap.TreeExplainer(model, feature_perturbation='tree_path_dependent', model_output='raw')(x)
    values, base = np.asarray(explanation.values), np.asarray(explanation.base_values)
    if values.shape != (len(sample), len(features), len(CLASSES)):
        raise ValueError(f'Unexpected SHAP shape {values.shape}')
    margin_error, prob_error = verify_explanations(values, base, margins, probabilities, prediction)
    output.mkdir(parents=True, exist_ok=False)
    chosen = values[np.arange(len(x)), :, prediction]
    np.savez_compressed(output / 'shap_values.npz', values=values, base_values=base, margins=margins,
                        probabilities=probabilities, predictions=prediction, scaled_features=x,
                        validation_indices=indices)
    sample_rows = sample[KEYS].copy()
    sample_rows['validation_index'] = indices
    sample_rows['predicted_class'] = [CLASSES[i] for i in prediction]
    sample_rows['predicted_probability'] = probabilities[np.arange(len(x)), prediction]
    sample_rows.to_csv(output / 'sample_rows.csv', index=False)
    by_class = np.abs(values).mean(axis=0)
    importance = pd.DataFrame(by_class, columns=CLASSES)
    importance.insert(0, 'feature', features)
    importance['mean_across_classes'] = by_class.mean(axis=1)
    importance.sort_values('mean_across_classes', ascending=False).to_csv(output / 'feature_importance.csv', index=False)
    import matplotlib.pyplot as plt
    selected = np.argsort(by_class.mean(axis=1))[-min(15, len(features)):]
    fig, ax = plt.subplots(figsize=(10, 6.5))
    ax.barh([features[i] for i in selected], by_class.mean(axis=1)[selected], color='#3c78b5')
    ax.set_xlabel('Mean absolute TreeSHAP value (raw class margin)')
    ax.set_title(f'Exploratory XGBoost: mean over five class outputs and {len(sample)} validation flows')
    fig.tight_layout()
    for ext in ('png', 'svg'):
        fig.savefig(output / f'global_feature_importance.{ext}', dpi=240, bbox_inches='tight')
    plt.close(fig)
    selected = np.argsort(np.abs(chosen[0]))[-min(15, len(features)):]
    fig, ax = plt.subplots(figsize=(10, 6.5))
    ax.barh([features[i] for i in selected], chosen[0, selected],
            color=['#c9633a' if chosen[0, i] > 0 else '#3c78b5' for i in selected])
    ax.axvline(0, color='black', linewidth=.8)
    ax.set_xlabel('TreeSHAP contribution to predicted class raw margin')
    ax.set_title(f'Exploratory validation flow {indices[0]}: predicted {CLASSES[prediction[0]]}')
    fig.tight_layout()
    for ext in ('png', 'svg'):
        fig.savefig(output / f'local_first_flow.{ext}', dpi=240, bbox_inches='tight')
    plt.close(fig)
    info = {'warning': WARNING, 'split': 'validation', 'sample_method': 'uniform without replacement',
            'seed': seed, 'rows_available': len(frame), 'rows_explained': len(sample),
            'sample_candidate_label_counts': sample_rows.Label.value_counts().to_dict(),
            'sample_prediction_counts': sample_rows.predicted_class.value_counts().to_dict(),
            'features': features, 'classes': CLASSES, 'explainer': 'TreeSHAP tree_path_dependent',
            'output_space': 'raw multiclass margins before softmax; not probabilities',
            'max_abs_margin_additivity_error': margin_error, 'max_abs_softmax_probability_error': prob_error,
            'interpretation': 'Signed feature contributions sum with the baseline to each raw class margin; '
                'softmax of all reconstructed margins reproduces model probabilities. Associations are not causal.',
            'versions': {'shap': shap.__version__, 'xgboost': xgboost.__version__, 'numpy': np.__version__, 'pandas': pd.__version__},
            'input_sha256': {str(path): sha256(path) for path, _ in checks}, 'script_sha256': sha256(__file__)}
    info['output_sha256'] = {path.name: sha256(path) for path in sorted(output.iterdir()) if path.is_file()}
    (output / 'shap_metadata.json').write_text(json.dumps(info, indent=2, allow_nan=False) + '\n')
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--sample-size', type=int, default=1024)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--trust-local-artifacts', action='store_true')
    args = parser.parse_args()
    print(json.dumps(explain(args.data_dir, args.output, args.sample_size, args.seed, args.trust_local_artifacts), indent=2))


if __name__ == '__main__':
    main()
