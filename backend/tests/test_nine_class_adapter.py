"""Synthetic contract checks only; these do not represent model performance."""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
import torch

from app.services.nine_class_adapter import CLASSES, NineClassAdapter, _sha256
from research.multiclass_benchmark import BASELINES, fit_model, predict
from research.nine_class_experiment import version_info


@pytest.fixture(params=BASELINES)
def frozen_run(tmp_path, request):
    family = request.param
    rng = np.random.RandomState(7)
    x = rng.normal(size=(45, 4)).astype(np.float32)
    y = np.tile(np.arange(9), 5)
    config = {'features': ['a', 'b', 'c', 'd'], 'classes': list(CLASSES), 'seed': 17,
              'trees': 3, 'epochs': 1, 'batch_size': 16}
    model, _ = fit_model(family, x, y, 'original', config, 9)
    filename = family + ('.joblib' if family == 'random_forest' else '.json' if family == 'xgboost' else '.pt')
    path = tmp_path / filename
    if family == 'random_forest':
        joblib.dump(model, path)
    elif family == 'xgboost':
        model.save_model(path)
    else:
        torch.save(model.state_dict(), path)
    np.savez(tmp_path / 'preprocessing.npz', median=np.array([1., 2., 3., 4.]),
             mean=np.array([.2, -.3, .4, -.1]), scale=np.array([1., 2., 3., 4.]))
    fingerprint = {'version': 'test', 'executable_sha256': 'a' * 64, 'configuration_sha256': 'b' * 64}
    manifest = tmp_path / 'manifest.json'
    manifest.write_text(json.dumps({'feature_order': config['features'], 'extractor': fingerprint}))
    key = family + '__original'
    frozen = {'manifest_sha256': _sha256(manifest), 'configuration': config, 'versions': version_info(),
              'preprocessor_sha256': _sha256(tmp_path / 'preprocessing.npz'), 'selected': key,
              'model_implementation_sha256': _sha256(Path(__file__).resolve().parents[1] / 'research' / 'multiclass_benchmark.py'),
              'models': {key: {'family': family, 'file': filename, 'sha256': _sha256(path)}}}
    freeze_path = tmp_path / 'frozen.json'
    freeze_path.write_text(json.dumps(frozen))
    freeze_hash = _sha256(freeze_path)
    for split in ('test', 'external'):
        (tmp_path / f'{split}_results.json').write_text(json.dumps({'selected': key, 'frozen_sha256': freeze_hash, 'models': {key: {}}}))
    frame = pd.DataFrame([[1., 2., np.inf, 4.], [9., 8., 7., 6.]], columns=config['features'])
    return tmp_path, manifest, fingerprint, freeze_hash, model, frame, config, family


def make_adapter(item, **overrides):
    path, manifest, fingerprint, freeze_hash, *_ = item
    options = {'expected_frozen_sha256': freeze_hash, 'extractor_fingerprint': fingerprint,
               'trust_local_artifacts': True}
    options.update(overrides)
    return NineClassAdapter(path, manifest, **options)


def test_exact_preprocessing_and_predictions(frozen_run):
    *_, model, frame, config, family = frozen_run
    adapter = make_adapter(frozen_run)
    result = adapter.predict(frame)
    expected = np.where(np.isfinite(frame.to_numpy()), frame.to_numpy(), [1., 2., 3., 4.])
    expected = ((expected - [.2, -.3, .4, -.1]) / [1., 2., 3., 4.]).astype(np.float32)
    np.testing.assert_array_equal(result['scaled_matrix'], expected)
    original_ids = predict(family, model, expected, config['batch_size'])
    assert result['predicted_class'] == [CLASSES[i] for i in original_ids]
    np.testing.assert_allclose(result['probabilities'].sum(axis=1), 1., atol=1e-6)
    assert result['probabilities'].shape == (len(frame), 9)
    with pytest.raises(ValueError, match='Missing required'):
        adapter.predict(frame.drop(columns='c'))


def test_reject_untrusted_or_mismatched_artifacts(frozen_run):
    with pytest.raises(ValueError, match='trust_local_artifacts'):
        make_adapter(frozen_run, trust_local_artifacts=False)
    with pytest.raises(ValueError, match='extractor fingerprint'):
        make_adapter(frozen_run, extractor_fingerprint={'version': 'other'})
    with pytest.raises(ValueError, match='hash mismatch'):
        make_adapter(frozen_run, expected_frozen_sha256='0' * 64)
    run = frozen_run[0]
    (run / 'preprocessing.npz').write_bytes(b'tampered')
    with pytest.raises(ValueError, match='hash mismatch'):
        make_adapter(frozen_run)
