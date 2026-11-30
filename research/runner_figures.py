"""Figures from a locally produced nine-class experiment, never synthetic placeholders.

Usage: generate_runner_figures(run_directory, output_directory). Only stages with
saved results are plotted; missing stages are reported as skipped. JSON hashes
link holdouts to the frozen selection but are not proof of provenance or truth.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

CLASSES = ('Benign', 'DoS', 'DDoS', 'Reconnaissance', 'Brute Force',
           'Exploit', 'Web Attack', 'MITM', 'Exfiltration')
BASELINES = ('random_forest', 'xgboost', 'mlp', 'cnn1d', 'lstm')
LABELS = {'random_forest': 'Random Forest', 'xgboost': 'XGBoost',
          'mlp': 'MLP', 'cnn1d': 'CNN', 'lstm': 'LSTM'}


def _sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1048576), b''):
            h.update(chunk)
    return h.hexdigest()


def _matrix(metrics, description):
    """Validate aggregate metrics against their saved confusion matrix."""
    cm = np.asarray(metrics['confusion_matrix'])
    if cm.shape != (9, 9) or not np.issubdtype(cm.dtype, np.integer) or (cm < 0).any():
        raise ValueError(f'{description}: invalid nine-class count matrix')
    if int(cm.sum()) != metrics['rows'] or cm.sum() == 0:
        raise ValueError(f'{description}: confusion matrix/row count mismatch')
    true = cm.sum(axis=1)
    pred = cm.sum(axis=0)
    tp = np.diag(cm)
    precision = np.divide(tp, pred, out=np.zeros(9, dtype=float), where=pred > 0)
    recall = np.divide(tp, true, out=np.zeros(9, dtype=float), where=true > 0)
    f1 = np.divide(2 * precision * recall, precision + recall,
                   out=np.zeros(9, dtype=float), where=(precision + recall) > 0)
    if not np.isclose(metrics['accuracy'], tp.sum() / cm.sum(), atol=1e-9):
        raise ValueError(f'{description}: inconsistent accuracy')
    if not np.isclose(metrics['macro_f1_all_manifest_classes'], f1.mean(), atol=1e-9):
        raise ValueError(f'{description}: inconsistent macro-F1')
    for i, label in enumerate(CLASSES):
        item = metrics['per_class'][label]
        if item['support'] != true[i] or not np.isclose(item['precision'], precision[i], atol=1e-9):
            raise ValueError(f'{description}: inconsistent per-class statistics for {label}')
        if true[i] and (not np.isclose(item['recall'], recall[i], atol=1e-9)
                        or not np.isclose(item['f1'], f1[i], atol=1e-9)):
            raise ValueError(f'{description}: inconsistent class recall/F1 for {label}')
        if not true[i] and (item['recall'] is not None or item['f1'] is not None):
            raise ValueError(f'{description}: unsupported class recall/F1 must be null')
    fp = int(true[0] - tp[0])
    rate = fp / true[0] if true[0] else None
    if metrics['benign_support'] != true[0] or metrics['benign_predicted_as_attack'] != fp:
        raise ValueError(f'{description}: inconsistent false-positive count')
    if (rate is None and metrics['benign_as_attack_false_positive_rate'] is not None or
        rate is not None and not np.isclose(metrics['benign_as_attack_false_positive_rate'], rate, atol=1e-9)):
        raise ValueError(f'{description}: inconsistent false-positive rate')
    return cm, precision, recall, f1, true


def _save(fig, out, filename):
    fig.tight_layout()
    for ext in ('png', 'svg'):
        fig.savefig(out / f'{filename}.{ext}', dpi=300, bbox_inches='tight')
    plt.close(fig)


def _comparison(stage, model_stats, out, dataset=None):
    suffix = stage if dataset is None else stage + '_' + ''.join(c if c.isalnum() else '_' for c in dataset)
    title = stage.replace('_', ' ').title() + (f' — {dataset}' if dataset else ' — all datasets combined')
    rows = []
    for family in BASELINES:
        metric = model_stats[family + '__original']
        cm, precision, recall, f1, support = _matrix(metric, family)
        rows.append({'model': LABELS[family], 'flows': metric['rows'],
                     'accuracy': metric['accuracy'],
                     'macro_precision_all_nine': float(precision.mean()),
                     'macro_recall_all_nine': float(recall.mean()),
                     'macro_f1_all_nine': metric['macro_f1_all_manifest_classes'],
                     'benign_false_positives': metric['benign_predicted_as_attack'],
                     'benign_support': metric['benign_support'],
                     'benign_fpr': metric['benign_as_attack_false_positive_rate'],
                     'classes_with_truth': int((support > 0).sum())})
        fig, axes = plt.subplots(1, 2, figsize=(14, 5.3), gridspec_kw={'width_ratios': [1.1, 1]})
        x = np.arange(9); width = .25
        # An absent truth class has undefined recall/F1, rather than a measured zero.
        recall_show = np.where(support > 0, recall, np.nan)
        f1_show = np.where(support > 0, f1, np.nan)
        for offset, values, label in ((-width, precision, 'Precision'), (0, recall_show, 'Recall'), (width, f1_show, 'F1')):
            axes[0].bar(x + offset, values, width=width, label=label)
        axes[0].set_xticks(x, [f'{c}\n(n={n})' for c, n in zip(CLASSES, support)], rotation=45, ha='right')
        axes[0].set_ylim(0, 1.05); axes[0].set_ylabel('Score'); axes[0].legend()
        axes[0].set_title('Per-class scores and ground-truth support')
        im = axes[1].imshow(cm, cmap='Blues'); fig.colorbar(im, ax=axes[1], label='Flow count', fraction=.046)
        axes[1].set_xticks(x, CLASSES, rotation=45, ha='right'); axes[1].set_yticks(x, CLASSES)
        axes[1].set_xlabel('Predicted class'); axes[1].set_ylabel('Ground-truth class')
        axes[1].set_title('Confusion matrix')
        for i in range(9):
            for j in range(9):
                axes[1].text(j, i, str(cm[i, j]), ha='center', va='center', fontsize=7,
                             color='white' if cm[i, j] > cm.max() / 2 else 'black')
        fig.suptitle(f'{LABELS[family]} baseline | {title} (n={metric["rows"]})')
        _save(fig, out, f'{suffix}_{family}_statistics')
    table = pd.DataFrame(rows)
    table.to_csv(out / f'{suffix}_baseline_statistics.csv', index=False)
    x = np.arange(len(table)); width=.19
    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax.bar(x-1.5*width, table.accuracy, width, label='Accuracy')
    ax.bar(x-.5*width, table.macro_precision_all_nine, width, label='Macro precision')
    ax.bar(x+.5*width, table.macro_recall_all_nine, width, label='Macro recall')
    ax.bar(x+1.5*width, table.macro_f1_all_nine, width, label='Macro-F1')
    ax.set_xticks(x, table.model, rotation=20, ha='right'); ax.set_ylim(0, 1.05)
    ax.set_ylabel('Score'); ax.set_title('Five baseline comparison | ' + title); ax.legend()
    ax.text(0, -.34, 'Macro scores use all nine classes; undefined class scores count as zero. Check class support in the CSV.',
            transform=ax.transAxes, fontsize=8)
    _save(fig, out, f'{suffix}_five_model_comparison')
    if table.benign_support.gt(0).all():
        fig, ax = plt.subplots(figsize=(9, 4.5))
        ax.bar(table.model, table.benign_fpr * 100, color='#bd7b36')
        for i, row in table.iterrows():
            ax.annotate(f'{int(row.benign_false_positives)}/{int(row.benign_support)}',
                        (i, row.benign_fpr * 100), xytext=(0, 4), textcoords='offset points', ha='center')
        ax.set_ylabel('Benign false-positive rate (%)'); ax.set_title('Five baseline false positives | ' + title)
        _save(fig, out, f'{suffix}_five_model_fpr')
    return table


def _candidate_comparison(stage, metrics, selected, out, dataset=None):
    suffix = stage if dataset is None else stage + '_' + ''.join(c if c.isalnum() else '_' for c in dataset)
    title = stage.replace('_', ' ').title() + (f' — {dataset}' if dataset else ' — all datasets combined')
    rows = []
    for key, item in metrics.items():
        rows.append({'candidate': key, 'selected_on_validation': key == selected,
                     'flows': item['rows'], 'macro_f1_all_nine': item['macro_f1_all_manifest_classes'],
                     'accuracy': item['accuracy'], 'benign_false_positives': item['benign_predicted_as_attack'],
                     'benign_support': item['benign_support'], 'benign_fpr': item['benign_as_attack_false_positive_rate'],
                     'classes_with_truth': sum(entry['support'] > 0 for entry in item['per_class'].values())})
    table = pd.DataFrame(rows).sort_values('macro_f1_all_nine', ascending=False)
    table.to_csv(out / f'{suffix}_all_candidates.csv', index=False)
    fig, ax = plt.subplots(figsize=(10, max(4, len(table)*.45)))
    ax.barh(table.candidate, table.macro_f1_all_nine,
            color=['#d18c35' if chosen else '#417fac' for chosen in table.selected_on_validation])
    ax.invert_yaxis(); ax.set_xlim(0, 1); ax.set_xlabel('Macro-F1 (all nine classes)')
    ax.set_title('Frozen candidates | ' + title + '\nValidation-selected candidate highlighted; do not reselect on held-out outcomes')
    _save(fig, out, f'{suffix}_all_candidate_comparison')

    # Each modification is compared with its own original on the same split.
    # A held-out delta is descriptive only and must not guide model selection.
    comparisons = []
    for key, item in metrics.items():
        family, separator, weighting = key.partition('__')
        if not separator or weighting == 'original':
            continue
        base_key = family + '__original'
        if base_key not in metrics:
            raise ValueError(f'{stage}/{key}: original candidate is missing')
        baseline = metrics[base_key]
        modified_fpr = item['benign_as_attack_false_positive_rate']
        base_fpr = baseline['benign_as_attack_false_positive_rate']
        comparisons.append({
            'candidate': key, 'baseline': base_key, 'weighting': weighting,
            'macro_f1_delta': item['macro_f1_all_manifest_classes'] - baseline['macro_f1_all_manifest_classes'],
            'accuracy_delta': item['accuracy'] - baseline['accuracy'],
            'benign_fpr_delta': (modified_fpr - base_fpr
                                 if modified_fpr is not None and base_fpr is not None else None),
            'benign_support': item['benign_support'],
        })
    if comparisons:
        delta = pd.DataFrame(comparisons)
        delta.to_csv(out / f'{suffix}_modification_deltas.csv', index=False)
        fig, ax = plt.subplots(figsize=(10, max(3.5, len(delta)*.6)))
        ax.barh(delta.candidate, delta.macro_f1_delta,
                color=['#43876d' if value >= 0 else '#b96352' for value in delta.macro_f1_delta])
        ax.axvline(0, color='#333333', linewidth=1)
        ax.invert_yaxis(); ax.set_xlabel('Macro-F1 change from same-family original')
        ax.set_title('Modification effects | ' + title + '\nPositive values indicate higher macro-F1 on this split')
        if stage != 'validation':
            ax.text(0, -.20, 'Held-out changes are descriptive; model selection used validation only.',
                    transform=ax.transAxes, fontsize=8)
        _save(fig, out, f'{suffix}_modification_deltas')


def generate_runner_figures(run_directory, output_directory):
    """Plot real saved runner JSON, with separate validation and holdout stages.

    Returns paths to newly generated files, in a fresh run-specific directory.
    Does not open prediction data or run models.
    A missing freeze yields no plots. Holdout SHA links are checked; external
    datasets are also charted separately, never treating all as one site.
    """
    run = Path(run_directory); out = Path(output_directory); freeze_path = run / 'frozen.json'
    if not freeze_path.is_file():
        print('SKIPPED: no frozen nine-class experiment; no performance figures generated.')
        return []
    frozen = json.loads(freeze_path.read_text())
    if tuple(frozen['configuration']['classes']) != CLASSES:
        raise ValueError('Frozen class order does not match the nine-class protocol')
    records = frozen['models']
    if any(f'{model}__original' not in records for model in BASELINES):
        raise ValueError('Frozen run does not contain all five baseline models')
    if frozen['selected'] not in records:
        raise ValueError('Frozen selected model is missing')
    validation = {key: record['validation'] for key, record in records.items()}
    validation_support = None
    for key, item in validation.items():
        support = _matrix(item, 'validation/' + key)[4]
        if validation_support is not None and not np.array_equal(support, validation_support):
            raise ValueError(f'validation/{key}: ground-truth support differs between candidates')
        validation_support = support
    holdouts = {}
    # Validate all available files before writing any figures.
    for stage, filename in [('internal_test', 'test_results.json'), ('external_test', 'external_results.json')]:
        path = run / filename
        if not path.is_file():
            print(f'SKIPPED {stage}: saved held-out results not found.')
            continue
        result = json.loads(path.read_text())
        if result['frozen_sha256'] != _sha(freeze_path) or result['selected'] != frozen['selected']:
            raise ValueError(f'{stage}: held-out results do not match the frozen selection')
        if set(result['models']) != set(records):
            raise ValueError(f'{stage}: candidate set differs from frozen models')
        datasets = set(result['observed_datasets'])
        stage_support = None
        dataset_support = {}
        for key, item in result['models'].items():
            matrix, _, _, _, support = _matrix(item, stage + '/' + key)
            if stage_support is not None and not np.array_equal(support, stage_support):
                raise ValueError(f'{stage}/{key}: ground-truth support differs between candidates')
            stage_support = support
            if set(item['per_dataset']) != datasets:
                raise ValueError(f'{stage}/{key}: per-dataset coverage differs')
            parts = []
            for dataset, scores in item['per_dataset'].items():
                submatrix, _, _, _, subset_support = _matrix(scores, stage + '/' + key + '/' + dataset)
                if dataset in dataset_support and not np.array_equal(dataset_support[dataset], subset_support):
                    raise ValueError(f'{stage}/{key}/{dataset}: ground-truth support differs between candidates')
                dataset_support[dataset] = subset_support
                parts.append(submatrix)
            if not parts or not np.array_equal(np.sum(parts, axis=0), matrix):
                raise ValueError(f'{stage}/{key}: per-dataset matrices do not sum to the overall matrix')
        holdouts[stage] = result
    out.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='run_' + _sha(freeze_path)[:12] + '_', dir=out))
    _comparison('validation', validation, out)
    _candidate_comparison('validation', validation, frozen['selected'], out)
    development = pd.DataFrame([{'candidate': key, 'family': record['family'], 'weighting': record['weighting'],
                                 'macro_f1_all_nine': record['validation']['macro_f1_all_manifest_classes'],
                                 'training_seconds': record['training_seconds'], 'selected': key == frozen['selected']}
                                for key, record in records.items()]).sort_values('macro_f1_all_nine', ascending=False)
    development.to_csv(out / 'validation_all_candidates.csv', index=False)
    timing = [records[family + '__original']['training_seconds'] for family in BASELINES]
    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax.bar([LABELS[family] for family in BASELINES], timing, color='#57917a')
    ax.set_ylabel('Training time (seconds)'); ax.set_title('Baseline fit times on this machine')
    ax.text(0, -.20, 'Runtime depends on hardware, implementation and hyperparameters.', transform=ax.transAxes, fontsize=8)
    _save(fig, out, 'validation_five_model_training_time')
    fig, ax = plt.subplots(figsize=(9, max(4, len(development)*.45)))
    ax.barh(development.candidate, development.macro_f1_all_nine,
            color=['#d18c35' if chosen else '#417fac' for chosen in development.selected])
    ax.invert_yaxis(); ax.set_xlim(0,1); ax.set_xlabel('Validation macro-F1 (all nine classes)')
    ax.set_title('Baseline and modified candidates; frozen selection highlighted')
    _save(fig, out, 'validation_baseline_and_modifications')
    completed=['validation']
    for stage, result in holdouts.items():
        _comparison(stage, result['models'], out)
        _candidate_comparison(stage, result['models'], frozen['selected'], out)
        for dataset in sorted(result['observed_datasets']):
            subset = {key: metrics['per_dataset'][dataset] for key, metrics in result['models'].items()}
            _comparison(stage, subset, out, dataset)
            _candidate_comparison(stage, subset, frozen['selected'], out, dataset)
        completed.append(stage)
    print('Saved real experiment figures for:', ', '.join(completed))
    print('Hashes link artifacts but do not establish label accuracy, extractor parity, or independent provenance.')
    return sorted(out.iterdir())
