"""Synthetic-only implementation tests; these are not study results."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest

from research import nine_class_experiment as original
from research import five_class_experiment as study


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def sample(tmp_path):
    splits = {}
    for index, split in enumerate(original.SPLITS):
        dataset = 'HIKARI-2021' if split == 'external' else 'TII-SSRC-23'
        rows = [dict(Label=label, Dataset=dataset, CaptureID=f'capture-{split}',
                     CaptureSHA256=f'{index + 1:064x}', SessionID=f'session-{split}',
                     feature1=i + j / 10, feature2=(i + j) % 3)
                for i, label in enumerate(study.CLASSES) for j in range(3)]
        path = tmp_path / f'{split}.csv'
        pd.DataFrame(rows).to_csv(path, index=False)
        splits[split] = dict(path=str(path), sha256=sha(path), datasets=[dataset])
    manifest = {'feature_order': ['feature1', 'feature2'], 'class_order': list(study.CLASSES),
                'source_label_mapping': study.SOURCE_LABEL_MAPPING.copy(),
                'extractor': {'version': 'synthetic-test-only', 'executable_sha256': 'a' * 64,
                              'configuration_sha256': 'b' * 64},
                'label_provenance': 'synthetic test fixture; not research data', 'splits': splits}
    path = tmp_path / 'manifest.json'
    path.write_text(json.dumps(manifest))
    return path, manifest, tmp_path


def run(*args):
    return subprocess.run([sys.executable, '-m', 'research.five_class_experiment', *map(str, args)],
                          cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True, timeout=120)


def test_declared_mapping_and_order_are_fixed(sample):
    path, manifest, root = sample
    manifest['source_label_mapping']['DoS'] = 'Benign'
    path.write_text(json.dumps(manifest))
    result = run('train', '--manifest', path, '--output', root / 'bad-map')
    assert result.returncode and 'source_label_mapping' in result.stderr
    manifest['source_label_mapping'] = study.SOURCE_LABEL_MAPPING.copy()
    manifest['class_order'] = list(reversed(study.CLASSES))
    path.write_text(json.dumps(manifest))
    result = run('train', '--manifest', path, '--output', root / 'bad-order')
    assert result.returncode and 'class_order' in result.stderr
    assert not (root / 'bad-map' / 'frozen.json').exists()


def test_unknown_canonical_labels_are_rejected(sample):
    path, manifest, root = sample
    file = root / 'train.csv'
    data = pd.read_csv(file, dtype={'CaptureSHA256': str})
    data.loc[0, 'Label'] = 'Exploit'
    data.to_csv(file, index=False)
    manifest['splits']['train']['sha256'] = sha(file)
    path.write_text(json.dumps(manifest))
    result = run('train', '--manifest', path, '--output', root / 'unknown')
    assert result.returncode and 'unknown labels' in result.stderr
    assert not (root / 'unknown' / 'frozen.json').exists()


def test_overlapping_session_rejected(sample):
    path, manifest, root = sample
    file = root / 'validation.csv'
    data = pd.read_csv(file, dtype={'CaptureSHA256': str})
    data['SessionID'] = 'session-train'
    data.to_csv(file, index=False)
    manifest['splits']['validation']['sha256'] = sha(file)
    path.write_text(json.dumps(manifest))
    result = run('train', '--manifest', path, '--output', root / 'overlap')
    assert result.returncode and 'SessionID overlaps' in result.stderr
    assert not (root / 'overlap' / 'frozen.json').exists()


def test_five_families_freeze_before_five_class_holdout(sample):
    path, manifest, root = sample
    # Keep holdouts unavailable until after the model selection is fixed.
    for split in ('test', 'external'):
        (root / f'{split}.csv').rename(root / f'{split}.sealed')
    output = root / 'run'
    args = ('--manifest', path, '--output', output)
    trained = run('train', *args, '--trees', 2, '--epochs', 1, '--batch-size', 9)
    assert trained.returncode == 0, trained.stderr
    frozen = json.loads((output / 'frozen.json').read_text())
    assert frozen['configuration']['classes'] == list(study.CLASSES)
    assert len(frozen['baseline_ranking']) == 5
    assert len(frozen['models']) in (7, 9)
    assert frozen['common_runner_sha256'] == sha(Path(original.__file__))
    assert not (output / 'test_results.json').exists()
    for split in ('test', 'external'):
        (root / f'{split}.sealed').rename(root / f'{split}.csv')
    assert run('evaluate', *args).returncode != 0
    assert not (output / 'evaluation_started.lock').exists()
    evaluated = run('evaluate', *args, '--trust-local-artifacts')
    assert evaluated.returncode == 0, evaluated.stderr
    for split in ('test', 'external'):
        result = json.loads((output / f'{split}_results.json').read_text())
        assert result['selected'] == frozen['selected']
        assert all(len(item['confusion_matrix']) == 5 for item in result['models'].values())
    assert run('evaluate', *args, '--trust-local-artifacts').returncode != 0


def test_missing_reconnaissance_in_validation_is_rejected(sample):
    path, manifest, root = sample
    file = root / 'validation.csv'
    data = pd.read_csv(file, dtype={'CaptureSHA256': str})
    data = data[data.Label != 'Reconnaissance']
    data.to_csv(file, index=False)
    manifest['splits']['validation']['sha256'] = sha(file)
    path.write_text(json.dumps(manifest))
    result = run('train', '--manifest', path, '--output', root / 'missing-class')
    assert result.returncode and 'Reconnaissance' in result.stderr
    assert not (root / 'missing-class' / 'frozen.json').exists()


def test_same_capture_hash_cannot_cross_train_validation(sample):
    path, manifest, root = sample
    file = root / 'validation.csv'
    data = pd.read_csv(file, dtype={'CaptureSHA256': str})
    data['CaptureSHA256'] = '0' * 63 + '1'
    data.to_csv(file, index=False)
    manifest['splits']['validation']['sha256'] = sha(file)
    path.write_text(json.dumps(manifest))
    result = run('train', '--manifest', path, '--output', root / 'capture-overlap')
    assert result.returncode and 'CaptureSHA256 overlaps' in result.stderr
    assert not (root / 'capture-overlap' / 'frozen.json').exists()


def test_missing_class_in_internal_test_blocks_evaluation(sample):
    path, manifest, root = sample
    file = root / 'test.csv'
    data = pd.read_csv(file, dtype={'CaptureSHA256': str})
    data = data[data.Label != 'Reconnaissance']
    data.to_csv(file, index=False)
    manifest['splits']['test']['sha256'] = sha(file)
    path.write_text(json.dumps(manifest))
    output = root / 'missing-test-class'
    args = ('--manifest', path, '--output', output)
    trained = run('train', *args, '--trees', 2, '--epochs', 1, '--batch-size', 9)
    assert trained.returncode == 0, trained.stderr
    evaluated = run('evaluate', *args, '--trust-local-artifacts')
    assert evaluated.returncode != 0 and 'Reconnaissance' in evaluated.stderr
    assert not (output / 'test_results.json').exists()
