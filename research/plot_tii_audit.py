"""Reproduce descriptive TII feature-match audit charts; these are not model metrics."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import pandas as pd

ROOT = Path(__file__).resolve().parent
AUDIT = ROOT / 'tii_combined_capture_audit'
OUT = ROOT / 'audit_figures'


def digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            sha.update(block)
    return sha.hexdigest()


def require(condition, message: str) -> None:
    if not condition:
        raise ValueError(message)


def load():
    metadata = json.loads((AUDIT / 'summary_metadata.json').read_text())
    summary_path = AUDIT / 'author_match_summary.json'
    pairs_path = AUDIT / 'candidate_pairs_for_review.csv'
    require(digest(summary_path) == metadata['audit_summary_sha256'], 'Audit summary hash mismatch')
    require(digest(pairs_path) == metadata['candidate_pairs_sha256'], 'Candidate pairs hash mismatch')
    summary = json.loads(summary_path.read_text())
    manifest = json.loads((AUDIT / 'input_manifest.json').read_text())
    require(summary['inputs']['local_csv_sha256'] == metadata['batch_csv_sha256'] == manifest['combined_csv_sha256'],
            'Batch identifiers disagree')
    captures = pd.read_csv(AUDIT / 'per_capture.csv')
    labels = pd.read_csv(AUDIT / 'candidate_source_labels.csv')
    require(not captures.audit_capture_id.duplicated().any(), 'Duplicate capture IDs')
    require(set(captures.audit_capture_id) == {x['capture_id'] for x in manifest['captures']}, 'Capture IDs disagree')
    expected = {x['capture_id']: x['flow_rows'] for x in manifest['captures']}
    require(all(row.local_flows == expected[row.audit_capture_id] for row in captures.itertuples()), 'Capture row counts disagree')
    cols = ['unique_candidate', 'ambiguous', 'unmatched', 'local_flows']
    require((captures[cols] >= 0).all().all(), 'Negative counts')
    require((captures.unique_candidate + captures.ambiguous + captures.unmatched == captures.local_flows).all(), 'Capture categories disagree')
    require(captures.local_flows.sum() == summary['local_rows'], 'Local flow total disagrees')
    for col, key in [('unique_candidate', 'unique_both_sides_local_rows'), ('ambiguous', 'ambiguous_local_rows'), ('unmatched', 'unmatched_local_rows')]:
        require(captures[col].sum() == summary[key], f'{col} total disagrees')
    by_capture = labels.groupby('capture_id').unique_candidate_flows.sum().to_dict()
    require(all(by_capture.get(row.audit_capture_id, 0) == row.unique_candidate for row in captures.itertuples()), 'Author-label candidate counts disagree')
    return summary, captures, labels


def save(fig, name):
    OUT.mkdir(parents=True, exist_ok=True)
    for ext in ('png', 'svg'):
        fig.savefig(OUT / f'{name}.{ext}', dpi=300, bbox_inches='tight')
    plt.close(fig)


def main():
    summary, captures, labels = load()
    plt.rcParams.update({'font.size': 10, 'axes.spines.top': False, 'axes.spines.right': False, 'svg.fonttype': 'none'})
    note = 'Provisional feature similarity only; not verified labels, model accuracy, or extractor validation.'

    names = ['Unique candidate on both sides', 'Ambiguous candidate', 'No candidate']
    counts = [summary['unique_both_sides_local_rows'], summary['ambiguous_local_rows'], summary['unmatched_local_rows']]
    fig, ax = plt.subplots(figsize=(9, 4.3))
    bars = ax.barh(names[::-1], counts[::-1], color=['#be7950', '#d6a93c', '#367aa5'])
    ax.set_xscale('log')
    ax.set_xlim(1, max(counts) * 5)
    ax.set_xlabel('Local flow rows (log scale)')
    ax.set_title('TII capture-to-author feature matching: overall', loc='left', weight='bold')
    for bar, n in zip(bars, counts[::-1]):
        ax.text(n * 1.12, bar.get_y() + bar.get_height()/2, f'{n:,} ({100*n/summary["local_rows"]:.2f}%)', va='center', fontsize=9)
    fig.text(.01, -.02, f'n = {summary["local_rows"]:,} rows from 10 captures. Timestamps excluded.\n{note}', fontsize=9)
    fig.tight_layout()
    save(fig, '01_matching_outcomes')

    c = captures.sort_values('local_flows', ascending=True)
    fig, ax = plt.subplots(figsize=(10, 6.2))
    y = range(len(c))
    unique = 100*c.unique_candidate/c.local_flows
    ambiguous = 100*c.ambiguous/c.local_flows
    unmatched = 100*c.unmatched/c.local_flows
    ax.barh(y, unique, color='#367aa5', label='Unique candidate')
    ax.barh(y, ambiguous, left=unique, color='#d6a93c', label='Ambiguous')
    ax.barh(y, unmatched, left=unique + ambiguous, color='#be7950', label='No candidate')
    ax.set_yticks(list(y), c.audit_capture_id.str.replace('_', ' ', regex=False))
    ax.set_xlim(0, 100)
    ax.set_xlabel('Percentage of local flows in each capture')
    ax.set_title('TII provisional matching outcomes by capture', loc='left', weight='bold')
    for pos, row in enumerate(c.itertuples()):
        ax.text(101, pos, f'n={row.local_flows:,}; A={row.ambiguous:,}; U={row.unmatched:,}', va='center', fontsize=8, clip_on=False)
    ax.legend(loc='upper left', bbox_to_anchor=(0, -0.08), ncol=3, fontsize=8)
    fig.text(.01, -.02, f'A = ambiguous; U = unmatched. Percentages use each capture’s local flow count.\n{note}', fontsize=9)
    fig.tight_layout(rect=(0, .06, .77, 1))
    save(fig, '02_matching_by_capture')

    lab = labels.groupby('Traffic Subtype', as_index=False).unique_candidate_flows.sum().sort_values('unique_candidate_flows')
    fig, ax = plt.subplots(figsize=(9, 5.7))
    bars = ax.barh(lab['Traffic Subtype'], lab.unique_candidate_flows, color='#5b83a6')
    ax.set_xscale('log')
    ax.set_xlim(1, lab.unique_candidate_flows.max() * 4)
    ax.set_xlabel('Unique candidate flows (log scale)')
    ax.set_title('Published TII labels attached to unique candidates', loc='left', weight='bold')
    for bar, n in zip(bars, lab.unique_candidate_flows):
        ax.text(n * 1.12, bar.get_y() + bar.get_height()/2, f'{n:,}', va='center', fontsize=9)
    fig.text(.01, -.02, 'Publisher subtype labels for feature-matched candidates only; not verified local ground truth.\nThese labels do not establish nine-class coverage or model performance.', fontsize=9)
    fig.tight_layout()
    save(fig, '03_candidate_author_labels')
    print(f'Wrote 3 audit figures as PNG and SVG to {OUT}')


if __name__ == '__main__':
    main()
