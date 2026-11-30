"""Plot an existing feature-parity diagnostic, not model performance."""
import json
from pathlib import Path
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'extractor_parity_sample/comparison.json'
OUT = ROOT / 'feature_figures'


def make_figure():
    data = json.loads(SOURCE.read_text())
    diffs = data['different_flow_count_by_feature']
    n = data['matched_directed_tuples']
    if not isinstance(n, int) or n < 1 or any(not isinstance(v, int) or v < 0 or v > n for v in diffs.values()):
        raise ValueError('Invalid feature comparison counts')
    ranked = sorted(diffs.items(), key=lambda x: (x[1], x[0]))
    fig, ax = plt.subplots(figsize=(10, max(5, len(ranked) * .35)))
    ax.barh([x[0] for x in ranked], [x[1] for x in ranked], color='#b45b38')
    ax.set_xlabel(f'Flows with differing values (out of {n} matched flows)')
    ax.set_xlim(0, n * 1.15)
    ax.set_title('Mac vs Java prototype: feature differences on one test capture', loc='left', weight='bold')
    for i, (_, count) in enumerate(ranked):
        ax.text(count + .12, i, str(count), va='center', fontsize=8)
    fig.text(.01, .01, f"{data['features_with_differences']} of {data['shared_features_compared']} shared features differed on at least one flow. "
             'Synthetic capture; not a model result or general validation.', fontsize=8)
    fig.tight_layout(rect=(0, .03, 1, 1))
    OUT.mkdir(exist_ok=True)
    for suffix in ('png','svg'):
        fig.savefig(OUT / f'01_baseline_feature_disagreement.{suffix}', dpi=300, bbox_inches='tight')
    plt.close(fig)
    return OUT


if __name__ == '__main__':
    print(make_figure())
