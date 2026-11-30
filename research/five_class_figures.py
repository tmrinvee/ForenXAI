"""Figures from actual five-class experiment JSON, never fabricated results."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

CLASSES = ('Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance')
FAMILIES = ('random_forest', 'xgboost', 'mlp', 'cnn1d', 'lstm')
LABELS = {'random_forest': 'Random Forest', 'xgboost': 'XGBoost', 'mlp': 'MLP', 'cnn1d': 'CNN', 'lstm': 'LSTM'}


def _sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def _validate(metric):
    cm = np.asarray(metric['confusion_matrix'])
    if cm.shape != (5, 5) or not np.issubdtype(cm.dtype, np.integer) or np.any(cm < 0):
        raise ValueError('Invalid five-class confusion matrix')
    truth, predicted, tp = cm.sum(axis=1), cm.sum(axis=0), np.diag(cm)
    if cm.sum() != metric['rows'] or metric['rows'] == 0:
        raise ValueError('Confusion matrix counts do not match recorded rows')
    precision = np.divide(tp, predicted, out=np.zeros(5, dtype=float), where=predicted > 0)
    recall = np.divide(tp, truth, out=np.zeros(5, dtype=float), where=truth > 0)
    f1 = np.divide(2 * precision * recall, precision + recall, out=np.zeros(5, dtype=float), where=precision+recall > 0)
    if not np.isclose(metric['accuracy'], tp.sum() / cm.sum()) or not np.isclose(metric['macro_f1_all_manifest_classes'], f1.mean()):
        raise ValueError('Aggregate metrics do not agree with the confusion matrix')
    for i, name in enumerate(CLASSES):
        val = metric['per_class'][name]
        if val['support'] != truth[i] or not np.isclose(val['precision'], precision[i]):
            raise ValueError(f'Per-class metrics do not match: {name}')
        if truth[i] and (not np.isclose(val['recall'], recall[i]) or not np.isclose(val['f1'], f1[i])):
            raise ValueError(f'Per-class recall/F1 do not match: {name}')
        if not truth[i] and (val['recall'] is not None or val['f1'] is not None):
            raise ValueError(f'Unsupported class has defined recall/F1: {name}')
    fp = int(truth[0] - tp[0])
    rate = fp / truth[0] if truth[0] else None
    if metric['benign_support'] != truth[0] or metric['benign_predicted_as_attack'] != fp:
        raise ValueError('Incorrect false-positive counts')
    reported = metric['benign_as_attack_false_positive_rate']
    if (rate is None and reported is not None) or (rate is not None and (reported is None or not np.isclose(rate, reported))):
        raise ValueError('Incorrect false-positive rate')
    return cm, truth, precision, recall, f1


def _save(fig, out, name):
    fig.tight_layout()
    for suffix in ('png', 'svg'):
        fig.savefig(out / f'{name}.{suffix}', dpi=250, bbox_inches='tight')
    plt.close(fig)


def generate(run_dir, output_dir):
    """Validate frozen results, then write figures in a new directory.

    Validation figures use validation data. Internal and external figures are
    generated only when linked held-out results exist. This validates metric
    arithmetic and linkage, not labels, group independence or extractor parity.
    """
    run, out = Path(run_dir), Path(output_dir)
    freeze_path = run / 'frozen.json'
    frozen = json.loads(freeze_path.read_text())
    if frozen['configuration']['classes'] != list(CLASSES):
        raise ValueError('Frozen run does not have the required five-class schema')
    models = frozen['models']
    if any(f'{name}__original' not in models for name in FAMILIES) or frozen['selected'] not in models:
        raise ValueError('Frozen run is missing baseline or selected models')
    stages = {'validation': {key: rec['validation'] for key, rec in models.items()}}
    for stage in ('test', 'external'):
        file = run / f'{stage}_results.json'
        if file.exists():
            result = json.loads(file.read_text())
            if result.get('frozen_sha256') != _sha(freeze_path) or result.get('selected') != frozen['selected']:
                raise ValueError(f'{stage}: holdout does not match frozen selection')
            if not set(models) <= set(result.get('models', {})):
                raise ValueError(f'{stage}: missing frozen candidates')
            stages[stage] = result['models']
    for metrics in stages.values():
        for key in models:
            _validate(metrics[key])
    out.mkdir(parents=True, exist_ok=False)
    for stage, stats in stages.items():
        records = []
        for key in models:
            metric = stats[key]
            cm, support, precision, recall, f1 = _validate(metric)
            family = models[key]['family']
            records.append({'candidate': key, 'family': family, 'accuracy': metric['accuracy'],
                            'macro_f1': metric['macro_f1_all_manifest_classes'],
                            'benign_fp': metric['benign_predicted_as_attack'], 'benign_support': metric['benign_support'],
                            'benign_fpr': metric['benign_as_attack_false_positive_rate'],
                            'n_benign': int(support[0]), 'n_dos': int(support[1]), 'n_ddos': int(support[2]),
                            'n_brute_force': int(support[3]), 'n_reconnaissance': int(support[4])})
            if key != f'{family}__original':
                continue
            fig, (ax, heat) = plt.subplots(1, 2, figsize=(11, 4.3))
            x = np.arange(5); width = .25
            for shift, values, label in ((-width, precision, 'Precision'), (0, np.where(support > 0, recall, np.nan), 'Recall'), (width, np.where(support > 0, f1, np.nan), 'F1')):
                ax.bar(x + shift, values, width=width, label=label)
            ax.set_xticks(x, [f'{name}\n(n={n})' for name, n in zip(CLASSES, support)], rotation=20, ha='right')
            ax.set_ylim(0, 1.05); ax.set_ylabel('Score'); ax.legend()
            pic = heat.imshow(cm, cmap='Blues'); fig.colorbar(pic, ax=heat, label='Flows')
            heat.set_xticks(x, CLASSES, rotation=25, ha='right'); heat.set_yticks(x, CLASSES)
            heat.set_xlabel('Predicted'); heat.set_ylabel('Ground truth')
            for i in range(5):
                for j in range(5):
                    heat.text(j, i, str(cm[i, j]), ha='center', va='center', color='white' if cm[i, j] > cm.max()/2 else 'black')
            fig.suptitle(f'{LABELS[family]} — {stage} (n={metric["rows"]})')
            _save(fig, out, f'{stage}_{family}_statistics')
        table = pd.DataFrame(records)
        table.to_csv(out / f'{stage}_candidate_statistics.csv', index=False)
        baseline = table[table.candidate.isin([f'{n}__original' for n in FAMILIES])].set_index('family').loc[list(FAMILIES)]
        fig, ax = plt.subplots(figsize=(8, 4.5))
        x = np.arange(5); width=.35
        ax.bar(x - width/2, baseline.accuracy, width, label='Accuracy')
        ax.bar(x + width/2, baseline.macro_f1, width, label='Macro-F1 (all five classes)')
        ax.set_xticks(x, [LABELS[n] for n in FAMILIES], rotation=20, ha='right')
        ax.set_ylim(0, 1.05); ax.set_title(f'Five original models — {stage}'); ax.legend()
        _save(fig, out, f'{stage}_five_model_comparison')
        if baseline.benign_support.gt(0).all():
            fig, ax = plt.subplots(figsize=(8, 4.5))
            ax.bar([LABELS[name] for name in FAMILIES], baseline.benign_fpr * 100)
            for position, (_, row) in enumerate(baseline.iterrows()):
                ax.annotate(f"{int(row.benign_fp)}/{int(row.benign_support)}",
                            (position, row.benign_fpr * 100), ha='center', va='bottom')
            ax.set_ylabel('Benign flows predicted as attacks (%)')
            ax.set_title(f'Benign false-positive rate — {stage}')
            ax.tick_params(axis='x', rotation=20)
            _save(fig, out, f'{stage}_benign_false_positive_rate')
        fig, ax = plt.subplots(figsize=(9, max(3, .4 * len(table))))
        ax.barh(table.candidate, table.macro_f1)
        ax.invert_yaxis(); ax.set_xlim(0, 1); ax.set_xlabel('Macro-F1 (all five classes)')
        ax.set_title(f'Original and modified models — {stage}')
        _save(fig, out, f'{stage}_modification_comparison')
    return {'stages': list(stages), 'output': str(out), 'selected': frozen['selected']}
