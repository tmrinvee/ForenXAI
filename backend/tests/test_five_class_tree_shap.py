"""Synthetic implementation tests, never thesis results."""
import json

import joblib
import numpy as np
import pandas as pd
import pytest

from research import five_class_tree_shap as module
from research import five_class_experiment as five_class
from research import nine_class_experiment as study


@pytest.fixture(params=['random_forest', 'xgboost'])
def trained_tree(tmp_path, request):
    family = request.param
    splits = {}
    for n, split in enumerate(study.SPLITS):
        dataset = 'HIKARI-2021' if split == 'external' else 'TII-SSRC-23'
        df = pd.DataFrame([{'Label': label, 'Dataset': dataset, 'CaptureID': split,
                            'CaptureSHA256': f'{n + 1:064x}', 'SessionID': split,
                            'one': i, 'two': i % 3} for i in range(15) for label in [five_class.CLASSES[i % 5]]])
        file = tmp_path / f'{split}.csv'
        df.to_csv(file, index=False)
        splits[split] = {'path': str(file), 'sha256': study.digest(file), 'datasets': [dataset]}
    manifest = {'feature_order': ['one', 'two'], 'extractor': {'version': 'synthetic',
                'executable_sha256': 'a'*64, 'configuration_sha256': 'b'*64},
                'label_provenance': 'synthetic implementation test', 'splits': splits,
                'class_order': list(five_class.CLASSES), 'source_label_mapping': five_class.SOURCE_LABEL_MAPPING}
    mpath = tmp_path / 'manifest.json'
    mpath.write_text(json.dumps(manifest))
    _, train_x, train_y = study.load_split(mpath, manifest, 'train', True, classes=five_class.CLASSES)
    x, _, imputer, scaler = study.prepare(train_x, train_x)
    model, _ = study.fit_model(family, x, train_y, 'original',
                               {'trees': 2, 'epochs': 1, 'seed': 42, 'batch_size': 15}, len(five_class.CLASSES))
    run = tmp_path / 'run'
    run.mkdir()
    np.savez(run / 'preprocessing.npz', median=imputer.statistics_, mean=scaler.mean_, scale=scaler.scale_)
    name = 'model.joblib' if family == 'random_forest' else 'model.json'
    if family == 'random_forest':
        joblib.dump(model, run / name)
    else:
        model.save_model(run / name)
    freeze = {'manifest_sha256': study.digest(mpath),
              **{name: study.digest(path) for name, path in five_class.CODE_PATHS.items()},
              'versions': study.version_info(), 'configuration': {'classes': list(five_class.CLASSES), 'features': manifest['feature_order']},
              'selected': family, 'models': {family: {'family': family, 'file': name, 'sha256': study.digest(run / name)}},
              'preprocessor_sha256': study.digest(run / 'preprocessing.npz')}
    (run / 'frozen.json').write_text(json.dumps(freeze))
    return mpath, run, family


def test_tree_shap_reconstructs_model_output(trained_tree, tmp_path):
    manifest, run, family = trained_tree
    with pytest.raises(ValueError, match='Trust is required'):
        module.explain(manifest, run, 'validation', tmp_path / 'not-trusted')
    with pytest.raises(FileNotFoundError):
        module.explain(manifest, run, 'test', tmp_path / 'unfrozen', trusted=True)
    output = module.explain(manifest, run, 'validation', tmp_path / 'explanations', sample_size=7, trusted=True)
    meta = json.loads((output / 'shap_metadata.json').read_text())
    assert meta['rows_explained'] == 7
    assert meta['output_space'] == ('class probability' if family == 'random_forest' else 'raw class margin, before softmax')
    assert meta['max_absolute_additivity_error'] < 5e-5
    with np.load(output / 'shap_values.npz') as values:
        assert values['class_values'].shape == (7, 2, len(five_class.CLASSES))
        np.testing.assert_allclose(values['base_values'] + values['class_values'].sum(axis=1), values['scores'], atol=5e-5)
    assert (output / 'global_predicted_class_shap.png').is_file()
    assert (output / 'local_first_flow_shap.svg').is_file()
    with pytest.raises(FileExistsError):
        module.explain(manifest, run, 'validation', output, trusted=True)
    freeze_path = run / 'frozen.json'
    frozen = json.loads(freeze_path.read_text())
    frozen['models'][family]['family'] = 'mlp'
    freeze_path.write_text(json.dumps(frozen))
    with pytest.raises(NotImplementedError, match='selected neural model'):
        module.explain(manifest, run, 'validation', tmp_path / 'neural', trusted=True)
    assert not (tmp_path / 'neural').exists()


def test_checks_all_frozen_code_hashes_and_manifest_mapping(trained_tree, tmp_path):
    manifest_path, run, _ = trained_tree
    freeze_path = run / 'frozen.json'
    original = json.loads(freeze_path.read_text())
    for key in five_class.CODE_PATHS:
        damaged = {**original, key: '0' * 64}
        freeze_path.write_text(json.dumps(damaged))
        with pytest.raises(ValueError, match='Manifest, code or software versions'):
            module.explain(manifest_path, run, 'validation', tmp_path / key, trusted=True)
        assert not (tmp_path / key).exists()
    freeze_path.write_text(json.dumps(original))
    manifest = json.loads(manifest_path.read_text())
    manifest['source_label_mapping'][next(iter(manifest['source_label_mapping']))] = 'INVALID'
    manifest_path.write_text(json.dumps(manifest))
    # Even if the freeze was updated with the edited manifest hash, the declared
    # class coarsening must match the exact five-class protocol.
    original['manifest_sha256'] = study.digest(manifest_path)
    freeze_path.write_text(json.dumps(original))
    with pytest.raises(ValueError, match='source_label_mapping'):
        module.explain(manifest_path, run, 'validation', tmp_path / 'mapping', trusted=True)


def test_holdout_requires_evaluation_for_exact_freeze_and_selection(trained_tree, tmp_path):
    manifest_path, run, family = trained_tree
    freeze_path = run / 'frozen.json'
    result_path = run / 'test_results.json'
    result_path.write_text(json.dumps({'frozen_sha256': '0' * 64, 'selected': family}))
    with pytest.raises(ValueError, match='Holdout results'):
        module.explain(manifest_path, run, 'test', tmp_path / 'bad-hash', trusted=True)
    result_path.write_text(json.dumps({'frozen_sha256': study.digest(freeze_path), 'selected': 'different'}))
    with pytest.raises(ValueError, match='Holdout results'):
        module.explain(manifest_path, run, 'test', tmp_path / 'bad-selection', trusted=True)


def test_rejects_changed_frozen_metadata_and_model_artifact(trained_tree, tmp_path):
    manifest_path, run, family = trained_tree
    freeze_path = run / 'frozen.json'
    original = json.loads(freeze_path.read_text())
    for key, value, message in (
        ('classes', list(reversed(five_class.CLASSES)), 'class ordering'),
        ('features', ['two', 'one'], 'feature ordering'),
    ):
        changed = json.loads(json.dumps(original))
        changed['configuration'][key] = value
        freeze_path.write_text(json.dumps(changed))
        with pytest.raises(ValueError, match=message):
            module.explain(manifest_path, run, 'validation', tmp_path / key, trusted=True)
    freeze_path.write_text(json.dumps(original))
    model_file = run / original['models'][family]['file']
    with model_file.open('ab') as out:
        out.write(b'changed')
    with pytest.raises(ValueError, match='model artifact checksum'):
        module.explain(manifest_path, run, 'validation', tmp_path / 'modified-model', trusted=True)
