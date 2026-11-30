import hashlib
import json
from pathlib import Path
import sys

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'research'))
import five_class_figures as figures


def results():
    return {'rows': 5, 'accuracy': 1.0, 'macro_f1_all_manifest_classes': 1.0,
            'confusion_matrix': [[int(i == j) for j in range(5)] for i in range(5)],
            'per_class': {name: {'support': 1, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0} for name in figures.CLASSES},
            'benign_support': 1, 'benign_predicted_as_attack': 0, 'benign_as_attack_false_positive_rate': 0.0}


def test_rejects_inconsistent_metrics():
    metric = results()
    figures._validate(metric)
    metric['macro_f1_all_manifest_classes'] = .5
    with pytest.raises(ValueError, match='Aggregate'):
        figures._validate(metric)


def test_report_uses_only_results_linked_to_freeze(tmp_path, monkeypatch):
    monkeypatch.setattr(figures, '_save', lambda fig, out, name: plt.close(fig))
    run, out = tmp_path / 'run', tmp_path / 'figures'
    run.mkdir()
    models = {f'{f}__original': {'family': f, 'validation': results()} for f in figures.FAMILIES}
    models['mlp__balanced'] = {'family': 'mlp', 'validation': results()}
    frozen = {'configuration': {'classes': list(figures.CLASSES)}, 'models': models, 'selected': 'mlp__balanced'}
    (run / 'frozen.json').write_text(json.dumps(frozen))
    assert figures.generate(run, out)['stages'] == ['validation']
    assert (out / 'validation_candidate_statistics.csv').exists()
    assert not (out / 'test_candidate_statistics.csv').exists()
    test = {'frozen_sha256': hashlib.sha256((run / 'frozen.json').read_bytes()).hexdigest(),
            'selected': frozen['selected'], 'models': {k: results() for k in models}}
    (run / 'test_results.json').write_text(json.dumps(test))
    assert figures.generate(run, tmp_path / 'with-test')['stages'] == ['validation', 'test']
    test['selected'] = 'random_forest__original'
    (run / 'test_results.json').write_text(json.dumps(test))
    with pytest.raises(ValueError, match='frozen selection'):
        figures.generate(run, tmp_path / 'invalid')
    assert not (tmp_path / 'invalid').exists()
