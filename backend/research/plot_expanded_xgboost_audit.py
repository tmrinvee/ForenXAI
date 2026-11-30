"""Plot recorded descriptive comparison, including per-class F1, not an independent test."""
import argparse
import json
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    audit = json.loads((args.directory / 'independent_audit.json').read_text())
    classes = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
    names = [('original', 'Original · 9,803 training flows', '#526e9d'),
             ('expanded_selected', 'Modified · 46,145 training flows', '#168a77')]
    fig, axes = plt.subplots(1, 2, figsize=(12.8, 5.8))
    x = np.arange(len(classes)); width = .36
    for i, (key, label, color) in enumerate(names):
        vals = [100 * audit['results']['test'][key]['per_class'][c]['f1'] for c in classes]
        axes[0].bar(x + (i-.5)*width, vals, width, label=label, color=color)
    axes[0].set_xticks(x, classes, rotation=20, ha='right')
    axes[0].set_ylim(0, 105)
    axes[0].set_ylabel('Per-class F1 (%)')
    axes[0].set_title('Previously inspected test rows')
    axes[0].legend(frameon=False, fontsize=8, loc='lower right')
    measures = [('macro_f1_all_manifest_classes', 'Macro-F1'), ('accuracy', 'Accuracy'),
                ('benign_as_attack_false_positive_rate', 'Benign FPR')]
    x2 = np.arange(len(measures))
    for i, (key, label, color) in enumerate(names):
        vals = [100 * audit['results']['test'][key][m] for m,_ in measures]
        bars = axes[1].bar(x2 + (i-.5)*width, vals, width, label=label, color=color)
        for bar, val in zip(bars, vals):
            axes[1].text(bar.get_x() + bar.get_width()/2, bar.get_height() + 1,
                         f'{val:.2f}', ha='center', va='bottom', fontsize=8)
    axes[1].set_xticks(x2, [s for _,s in measures])
    axes[1].set_ylim(0, 110)
    axes[1].set_ylabel('Percent')
    axes[1].set_title('Test aggregate metrics')
    for ax in axes:
        ax.grid(axis='y', color='#d7dee8', alpha=.6)
        ax.set_axisbelow(True)
        ax.spines[['top','right']].set_visible(False)
    fig.suptitle('Exploratory XGBoost comparison on previously inspected test rows', fontsize=13, weight='bold', y=.98)
    fig.text(.5,.055,'Different training-set sizes; shared captures; unverified labels and extractor; 68 benign test rows.',
             ha='center', fontsize=9)
    fig.text(.5,.025,'Training size and hyperparameters changed together. This is not an independent test.', ha='center',fontsize=9)
    fig.tight_layout(rect=(0,.10,1,.92))
    fig.savefig(args.directory / 'expanded_test_comparison.png', dpi=190, bbox_inches='tight')
    fig.savefig(args.directory / 'expanded_test_comparison.svg', bbox_inches='tight')
    plt.close(fig)


if __name__ == '__main__':
    main()
