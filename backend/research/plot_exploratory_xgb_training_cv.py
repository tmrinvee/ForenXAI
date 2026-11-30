"""Plot the previously recorded training-only five-fold comparison."""
import argparse
import json
from pathlib import Path
import matplotlib.pyplot as plt
from matplotlib.ticker import PercentFormatter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    result = json.loads((args.directory / 'metrics.json').read_text())
    fig, axes = plt.subplots(1, 2, figsize=(12, 5.4))
    variants = [('original', 'Original', '#526e9d'), ('previous_validation_selected', 'Modified', '#168a77')]
    measures = [('macro_f1_all_manifest_classes', 'Macro-F1 (higher is better)'),
                ('benign_as_attack_false_positive_rate', 'Benign false-positive rate (lower is better)')]
    for ax, (metric, label) in zip(axes, measures):
        for key, name, color in variants:
            rows = sorted((r for r in result['fold_results'] if r['model'] == key), key=lambda r:r['fold'])
            ax.plot([r['fold'] for r in rows], [r[metric] for r in rows],
                    marker='o', linewidth=2, markersize=6, color=color, label=name)
        ax.set_xticks([1, 2, 3, 4, 5])
        ax.set_xlabel('Fold of original training rows')
        ax.set_ylabel(label)
        ax.yaxis.set_major_formatter(PercentFormatter(xmax=1, decimals=1))
        ax.grid(axis='y', color='#d7dee8', alpha=.65)
        ax.legend(frameon=False, loc='best')
        ax.spines[['top', 'right']].set_visible(False)
    axes[0].set_ylim(.96, 1.0)
    axes[1].set_ylim(0, .20)
    fig.suptitle('Exploratory training-only cross-validation', fontsize=14, weight='bold', y=.98)
    fig.text(.5, .055, 'Unverified labels; defective extractor; captures shared across folds. '
             'Each fold contains 40–41 benign rows.', ha='center', fontsize=9)
    fig.text(.5, .025, 'Modified configuration was chosen after inspecting validation results; '
             'this is not an independent test.', ha='center', fontsize=9)
    fig.tight_layout(rect=(0, .1, 1, .92))
    fig.savefig(args.directory / 'training_cv_comparison.png', dpi=190, bbox_inches='tight')
    fig.savefig(args.directory / 'training_cv_comparison.svg', bbox_inches='tight')
    plt.close(fig)


if __name__ == '__main__':
    main()
