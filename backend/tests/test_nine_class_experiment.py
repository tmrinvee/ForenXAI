"""The fixtures below are synthetic implementation tests, never research results."""
import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pandas as pd
import pytest
import numpy as np

from research import nine_class_experiment as study
from research.multiclass_benchmark import metrics


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def fixture(tmp_path):
    splits = {}
    classes = study.CLASSES
    for index, split in enumerate(study.SPLITS):
        dataset = 'HIKARI-2021' if split == 'external' else 'TII-SSRC-23'
        rows = [dict(Label=label, Dataset=dataset, CaptureID=f'capture-{split}',
                     CaptureSHA256=f'{index + 1:064x}', SessionID=f'session-{split}',
                     feature1=i, feature2=i % 3) for i, label in enumerate(classes)]
        path = tmp_path / f'{split}.csv'
        pd.DataFrame(rows).to_csv(path, index=False)
        splits[split] = dict(path=str(path), sha256=sha(path), datasets=[dataset])
    manifest = dict(feature_order=['feature1', 'feature2'],
                    extractor=dict(version='synthetic-test-only', executable_sha256='a' * 64,
                                   configuration_sha256='b' * 64),
                    label_provenance='synthetic test fixture; not research data', splits=splits)
    path = tmp_path / 'manifest.json'
    path.write_text(json.dumps(manifest))
    return path, manifest, tmp_path


def run(*args):
    return subprocess.run([sys.executable, '-m', 'research.nine_class_experiment', *map(str, args)],
                          cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True, timeout=90)


def test_macro_f1_observed_classes_requires_ground_truth_support():
    # True labels contain only class 0; class 1 occurs only as a prediction.
    # Class 0 F1 is 2/3, while averaging over the true-or-predicted union is 1/3.
    result = metrics(np.array([0, 0]), np.array([0, 1]), study.CLASSES)
    assert result['macro_f1_observed_classes'] == pytest.approx(2 / 3)
    assert result['macro_f1_true_or_predicted_classes'] == pytest.approx(1 / 3)
    assert result['macro_f1_all_manifest_classes'] == pytest.approx(2 / 27)


def test_training_refuses_to_freeze_if_implementation_changes(fixture, monkeypatch):
    path, _, root = fixture
    script = root / 'script.py'
    implementation = root / 'implementation.py'
    script.write_text('unchanged')
    implementation.write_text('before fitting')
    monkeypatch.setattr(study, 'CODE_PATHS', {'script_sha256': script,
                                               'model_implementation_sha256': implementation})
    actual_fit = study.fit_model
    def change_during_fit(*args):
        implementation.write_text('changed during fitting')
        return actual_fit(*args)
    monkeypatch.setattr(study, 'fit_model', change_during_fit)
    out = root / 'changed-code-run'
    args = SimpleNamespace(manifest=path, output=out, seed=42, trees=1, epochs=1, batch_size=9)
    with pytest.raises(RuntimeError, match='code changed during fitting'):
        study.train(args)
    assert not (out / 'frozen.json').exists()


@pytest.mark.parametrize('target', ['manifest', 'train', 'validation'])
def test_training_refuses_to_freeze_if_input_changes(fixture, monkeypatch, target):
    path, _, root = fixture
    changed_file = path if target == 'manifest' else root / f'{target}.csv'
    actual_fit = study.fit_model
    def change_during_fit(*args):
        changed_file.write_text(changed_file.read_text() + '\n')
        return actual_fit(*args)
    monkeypatch.setattr(study, 'fit_model', change_during_fit)
    out = root / 'changed-input-run'
    args = SimpleNamespace(manifest=path, output=out, seed=42, trees=1, epochs=1, batch_size=9)
    with pytest.raises(RuntimeError, match='changed during fitting'):
        study.train(args)
    assert not (out / 'frozen.json').exists()


def test_split_group_overlap_is_rejected(fixture):
    path, manifest, root = fixture
    data = pd.read_csv(root / 'validation.csv', dtype={'CaptureSHA256': str})
    data['SessionID'] = 'session-train'
    data.to_csv(root / 'validation.csv', index=False)
    manifest['splits']['validation']['sha256'] = sha(root / 'validation.csv')
    path.write_text(json.dumps(manifest))
    result = run('train', '--manifest', path, '--output', root / 'bad-run', '--trees', 1, '--epochs', 1)
    assert result.returncode != 0
    assert 'SessionID overlaps' in result.stderr


def test_capture_identity_and_external_source_are_checked(fixture):
    path, manifest, root = fixture
    data = pd.read_csv(root / 'train.csv', dtype={'CaptureSHA256': str})
    data.loc[0, 'CaptureID'] = 'conflicting-capture-id'
    data.to_csv(root / 'train.csv', index=False)
    manifest['splits']['train']['sha256'] = sha(root / 'train.csv')
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='inconsistent capture'):
        study.load_split(path, manifest, 'train')
    manifest['splits']['external']['datasets'] = ['TII-SSRC-23']
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='external: datasets'):
        study.read_manifest(path)


def test_training_rejects_a_feature_without_finite_observations(fixture):
    path, manifest, root = fixture
    data = pd.read_csv(root / 'train.csv', dtype={'CaptureSHA256': str})
    data['feature1'] = float('inf')
    data.to_csv(root / 'train.csv', index=False)
    manifest['splits']['train']['sha256'] = sha(root / 'train.csv')
    path.write_text(json.dumps(manifest))
    result = run('train', '--manifest', path, '--output', root / 'missing-feature', '--trees', 1, '--epochs', 1)
    assert result.returncode != 0
    assert 'feature(s) contain no finite observations' in result.stderr
    assert not list((root / 'missing-feature').glob('*.joblib'))
    assert not (root / 'missing-feature' / 'frozen.json').exists()


@pytest.mark.parametrize(('variant_scores', 'expected_attempts', 'expected_selection'), [
    ({'a__sqrt_balanced': .81, 'a__balanced': .79}, ['a'], 'a__sqrt_balanced'),
    ({'a__sqrt_balanced': .8, 'a__balanced': .79, 'b__sqrt_balanced': .82,
      'b__balanced': .78}, ['a', 'b'], 'b__sqrt_balanced'),
    ({'a__sqrt_balanced': .8, 'a__balanced': .79, 'b__sqrt_balanced': .79,
      'b__balanced': .78}, ['a', 'b'], 'a__original'),
])
def test_conditional_modification_selection(variant_scores, expected_attempts, expected_selection):
    rank = ['a', 'b', 'c', 'd', 'e']
    records = {f'{name}__original': {'validation': {'macro_f1_all_manifest_classes': value}}
               for name, value in zip(rank, [.8, .75, .7, .6, .5])}
    attempted = []
    def fit(name, mode):
        attempted.append(name)
        records[f'{name}__{mode}'] = {'validation': {'macro_f1_all_manifest_classes':
                                                     variant_scores[f'{name}__{mode}']}}
    selected, decision = study.develop_top_models(rank, records, fit)
    assert list(dict.fromkeys(attempted)) == expected_attempts
    assert selected == expected_selection
    assert decision['second_modifications_attempted'] == ('b' in expected_attempts)


def test_full_separate_stages_use_no_holdout_before_freeze(fixture):
    path, manifest, root = fixture
    # Rename holdouts: train must not open either file even though manifest records their paths/hash.
    for split in ('test', 'external'):
        (root / f'{split}.csv').rename(root / f'{split}.sealed')
    output = root / 'run'
    args = ('--manifest', path, '--output', output)
    train = run('train', *args, '--trees', 2, '--epochs', 1, '--batch-size', 9)
    assert train.returncode == 0, train.stderr
    frozen = json.loads((output / 'frozen.json').read_text())
    assert len(frozen['baseline_ranking']) == 5
    assert len(frozen['models']) in (7, 9)
    assert frozen['observed_datasets']['train'] == ['TII-SSRC-23']
    assert not (output / 'test_results.json').exists()
    for split in ('test', 'external'):
        (root / f'{split}.sealed').rename(root / f'{split}.csv')
    assert run('evaluate', *args).returncode != 0  # explicit trust required
    model_file = output / frozen['models'][frozen['selected']]['file']
    original = model_file.read_bytes()
    model_file.write_bytes(original + b'tampered')
    assert run('evaluate', *args, '--trust-local-artifacts').returncode != 0
    assert not (output / 'evaluation_started.lock').exists()
    model_file.write_bytes(original)
    pre = output / 'preprocessing.npz'
    original_pre = pre.read_bytes()
    pre.write_bytes(original_pre + b'tampered')
    assert run('evaluate', *args, '--trust-local-artifacts').returncode != 0
    assert not (output / 'evaluation_started.lock').exists()
    pre.write_bytes(original_pre)
    evaluation = run('evaluate', *args, '--trust-local-artifacts')
    assert evaluation.returncode == 0, evaluation.stderr
    for split in ('test', 'external'):
        result = json.loads((output / f'{split}_results.json').read_text())
        assert result['selected'] == frozen['selected']
        assert result['observed_datasets'] == (['HIKARI-2021'] if split == 'external' else ['TII-SSRC-23'])
        assert len(result['models']) == len(frozen['models'])
        assert all(len(m['confusion_matrix']) == 9 for m in result['models'].values())
    assert run('evaluate', *args, '--trust-local-artifacts').returncode != 0


def test_individual_and_comparison_figures_use_real_runner_schema(fixture, monkeypatch):
    # Actual runner outputs from a synthetic fixture test implementation only.
    # Nothing generated here is a scientific finding or a paper figure.
    path, _, root = fixture
    output = root / 'actual-run'
    args = ('--manifest', path, '--output', output)
    training = run('train', *args, '--trees', 2, '--epochs', 1, '--batch-size', 9)
    assert training.returncode == 0, training.stderr
    evaluation = run('evaluate', *args, '--trust-local-artifacts')
    assert evaluation.returncode == 0, evaluation.stderr
    source = Path(__file__).resolve().parents[2] / 'research' / 'runner_figures.py'
    spec = importlib.util.spec_from_file_location('runner_figures', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    filenames = []
    def fake_save(fig, out, name):
        filenames.append(name)
        # A one-pixel image in pytest's temporary folder tests notebook display only.
        (out / f'{name}.png').write_bytes(base64.b64decode(
            'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='))
        module.plt.close(fig)
    monkeypatch.setattr(module, '_save', fake_save)
    generated = module.generate_runner_figures(output, root / 'plots')
    assert generated and any(path.suffix == '.csv' for path in generated)
    assert any(path.suffix == '.png' for path in generated)
    for stage in ('validation', 'internal_test', 'external_test'):
        for model in module.BASELINES:
            assert f'{stage}_{model}_statistics' in filenames
        assert f'{stage}_five_model_comparison' in filenames
    assert 'validation_baseline_and_modifications' in filenames
    assert 'validation_modification_deltas' in filenames
    assert 'internal_test_modification_deltas' in filenames
    validation_dir = generated[0].parent
    import pandas as pd
    baselines = pd.read_csv(validation_dir / 'validation_baseline_statistics.csv')
    assert {'macro_precision_all_nine', 'macro_recall_all_nine', 'macro_f1_all_nine'} <= set(baselines.columns)
    deltas = pd.read_csv(validation_dir / 'validation_modification_deltas.csv')
    frozen = json.loads((output / 'frozen.json').read_text())
    for _, row in deltas.iterrows():
        models = frozen['models']
        expected = (models[row['candidate']]['validation']['macro_f1_all_manifest_classes'] -
                    models[row['baseline']]['validation']['macro_f1_all_manifest_classes'])
        assert row['macro_f1_delta'] == pytest.approx(expected)
    assert 'external_test_HIKARI_2021_five_model_comparison' in filenames
    # Repeated notebook runs write to a fresh directory so old plots are not mistaken for results.
    regenerated = module.generate_runner_figures(output, root / 'plots')
    assert generated[0].parent != regenerated[0].parent
    # A detached/mismatched holdout must never be plotted.
    holdout = output / 'test_results.json'
    data = json.loads(holdout.read_text())
    data['frozen_sha256'] = '0' * 64
    holdout.write_text(json.dumps(data))
    with pytest.raises(ValueError, match='do not match the frozen selection'):
        module.generate_runner_figures(output, root / 'plots')


def test_missing_run_does_not_generate_placeholder_figures(tmp_path):
    source = Path(__file__).resolve().parents[2] / 'research' / 'runner_figures.py'
    spec = importlib.util.spec_from_file_location('runner_figures', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.generate_runner_figures(tmp_path / 'missing', tmp_path / 'out') == []
    assert not (tmp_path / 'out').exists()
