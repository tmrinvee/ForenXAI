"""Explain a trusted frozen five-class tree candidate; never fit or reselect.

Example, from backend: python -m research.five_class_tree_shap --manifest PATH
    --run RUN_DIR --split validation --output NEW_DIR --trust-local-artifacts

Only explain held-out partitions after their frozen evaluation is complete.
Artifacts can contain sensitive capture identifiers. Do not publish without review.
The returned values explain the sampled flows, not the entire population.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import xgboost

from research import nine_class_experiment as study
from research import five_class_experiment as five_class


def explain(manifest_path, run_dir, split, output, sample_size=100, seed=42, trusted=False):
    if not trusted:
        raise ValueError('Trust is required: locally trained joblib artifacts can execute code')
    if split not in ('validation', 'test', 'external') or sample_size < 1:
        raise ValueError('Choose validation, test or external and a positive sample size')
    manifest_path, manifest = study.read_manifest(manifest_path)
    five_class.check_manifest(manifest)
    run = Path(run_dir)
    freeze_path = run / 'frozen.json'
    frozen = json.loads(freeze_path.read_text())
    if (study.digest(manifest_path) != frozen['manifest_sha256']
            or any(study.digest(path) != frozen.get(name) for name, path in five_class.CODE_PATHS.items())
            or study.version_info() != frozen['versions']):
        raise ValueError('Manifest, code or software versions differ from the frozen run')
    if tuple(frozen['configuration']['classes']) != five_class.CLASSES:
        raise ValueError('Frozen class ordering does not match the study')
    if frozen['configuration'].get('features') != manifest['feature_order']:
        raise ValueError('Frozen feature ordering does not match the manifest')
    if split != 'validation':
        results = json.loads((run / f'{split}_results.json').read_text())
        if results['frozen_sha256'] != study.digest(freeze_path) or results['selected'] != frozen['selected']:
            raise ValueError('Holdout results do not match the frozen selection')
    record = frozen['models'][frozen['selected']]
    family = record['family']
    if family not in ('random_forest', 'xgboost'):
        raise NotImplementedError('SHAP has not been validated for the selected neural model; no explanations generated')
    model_path = run / record['file']
    if Path(record['file']).name != record['file'] or study.digest(model_path) != record['sha256']:
        raise ValueError('Frozen model artifact checksum mismatch')
    pre_path = run / 'preprocessing.npz'
    if study.digest(pre_path) != frozen['preprocessor_sha256']:
        raise ValueError('Frozen preprocessing artifact checksum mismatch')
    output = Path(output)
    if output.exists():
        raise FileExistsError('SHAP output must be a new directory')
    frame, features, _ = study.load_split(manifest_path, manifest, split, split == 'validation', classes=five_class.CLASSES)
    indices = np.sort(np.random.default_rng(seed).choice(len(frame), min(sample_size, len(frame)), replace=False))
    with np.load(pre_path, allow_pickle=False) as pre:
        raw = features.iloc[indices].to_numpy(dtype=np.float64)
        x = np.asarray((np.where(np.isnan(raw), pre['median'], raw) - pre['mean']) / pre['scale'], dtype=np.float32)
    if not np.isfinite(x).all():
        raise ValueError('Preprocessed values are not finite')
    if family == 'random_forest':
        model = joblib.load(model_path)  # Explicitly trusted local artifact only.
        scores = model.predict_proba(x)
        space = 'class probability'
    else:
        model = xgboost.XGBClassifier()
        model.load_model(model_path)
        scores = np.asarray(model.predict(x, output_margin=True))
        space = 'raw class margin, before softmax'
    if not np.array_equal(model.classes_, np.arange(len(five_class.CLASSES))):
        raise ValueError('Model class order does not match the study')
    if model.n_features_in_ != len(manifest['feature_order']):
        raise ValueError('Model feature count does not match the study')
    predictions = np.asarray(model.predict(x), dtype=int)
    if not np.array_equal(scores.argmax(axis=1), predictions):
        raise ValueError('Model score and predicted class disagree')

    import shap
    explanation = shap.TreeExplainer(model, feature_perturbation='tree_path_dependent', model_output='raw')(x)
    values = np.asarray(explanation.values)
    base = np.asarray(explanation.base_values)
    expected_shape = (len(x), len(manifest['feature_order']), len(five_class.CLASSES))
    if values.shape != expected_shape or base.shape != scores.shape:
        raise ValueError(f'Unsupported TreeSHAP shapes: values {values.shape}, base {base.shape}')
    if not np.isfinite(values).all() or not np.isfinite(base).all():
        raise ValueError('TreeSHAP returned non-finite values')
    reconstructed = base + values.sum(axis=1)
    if not np.allclose(reconstructed, scores, rtol=5e-4, atol=5e-5):
        raise ValueError('TreeSHAP contributions do not reconstruct the actual model output')
    rows = np.arange(len(x))
    chosen = values[rows, :, predictions]
    output.mkdir(parents=True, exist_ok=False)
    np.savez_compressed(output / 'shap_values.npz', row_indices=indices, predictions=predictions,
                        scaled_features=x, class_values=values, base_values=base, scores=scores,
                        predicted_class_values=chosen)
    metadata = {
        'frozen_sha256': study.digest(freeze_path), 'model_sha256': record['sha256'],
        'manifest_sha256': study.digest(manifest_path), 'partition_sha256': manifest['splits'][split]['sha256'],
        'selected_candidate': frozen['selected'], 'split': split, 'sample_seed': seed,
        'rows_available': len(frame), 'rows_explained': len(indices),
        'features': manifest['feature_order'], 'classes': list(five_class.CLASSES),
        'source_label_mapping': manifest['source_label_mapping'],
        'explainer': 'TreeSHAP tree-path-dependent', 'shap_version': shap.__version__,
        'output_space': space, 'max_absolute_additivity_error': float(np.max(np.abs(reconstructed - scores))),
        'interpretation': 'Contributions explain model output under explainer assumptions, not causation. Summaries across predicted classes combine different class outputs.',
        'warning': 'Hashes and this check do not establish label correctness, extractor parity or independence.'}
    # These figures use the verified output above; no model or test data are fit.
    import matplotlib.pyplot as plt
    order = np.argsort(np.abs(chosen).mean(axis=0))[-min(15, chosen.shape[1]):]
    fig, ax = plt.subplots(figsize=(9, max(4, len(order) * .32)))
    ax.barh([manifest['feature_order'][i] for i in order], np.abs(chosen).mean(axis=0)[order])
    ax.set_xlabel(f'Mean absolute SHAP value ({space})')
    ax.set_title(f'Predicted-class contributions; {split}, sampled n={len(x)}')
    fig.tight_layout()
    fig.savefig(output / 'global_predicted_class_shap.png', dpi=300, bbox_inches='tight')
    fig.savefig(output / 'global_predicted_class_shap.svg', bbox_inches='tight')
    plt.close(fig)
    order = np.argsort(np.abs(chosen[0]))[-min(15, chosen.shape[1]):]
    fig, ax = plt.subplots(figsize=(9, max(4, len(order) * .32)))
    ax.barh([manifest['feature_order'][i] for i in order], chosen[0, order],
            color=['#bc6639' if chosen[0, i] > 0 else '#417fac' for i in order])
    ax.axvline(0, color='black', linewidth=.8)
    ax.set_xlabel(f'SHAP contribution ({space})')
    ax.set_title(f'First sampled flow, row {indices[0]} — predicted {five_class.CLASSES[predictions[0]]}')
    fig.tight_layout()
    fig.savefig(output / 'local_first_flow_shap.png', dpi=300, bbox_inches='tight')
    fig.savefig(output / 'local_first_flow_shap.svg', bbox_inches='tight')
    plt.close(fig)
    metadata['helper_sha256'] = study.digest(__file__)
    metadata['output_sha256'] = {name: study.digest(output / name) for name in (
        'shap_values.npz', 'global_predicted_class_shap.png', 'global_predicted_class_shap.svg',
        'local_first_flow_shap.png', 'local_first_flow_shap.svg')}
    # Metadata is written last; an interrupted figure export is not a complete run.
    study.write_json(output / 'shap_metadata.json', metadata)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--run', required=True)
    parser.add_argument('--split', choices=('validation', 'test', 'external'), required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--sample-size', type=int, default=100)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--trust-local-artifacts', action='store_true')
    args = parser.parse_args()
    print(explain(args.manifest, args.run, args.split, args.output, args.sample_size, args.seed, args.trust_local_artifacts))


if __name__ == '__main__':
    main()
