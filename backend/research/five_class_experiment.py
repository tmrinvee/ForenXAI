"""Provisional five-class study; no existing artifact or label is made valid by this code.

Use only independently reviewed PCAP-to-flow labels and documented disjoint groups.
The source-label mapping is a declaration, not verification of its application.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from research import nine_class_experiment as common

CLASSES = ('Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance')
SOURCE_LABEL_MAPPING = {name: name for name in CLASSES}
CODE_PATHS = {'script_sha256': Path(__file__),
              'common_runner_sha256': Path(common.__file__),
              'model_implementation_sha256': Path(common.__file__).with_name('multiclass_benchmark.py')}


def check_manifest(manifest):
    if manifest.get('class_order') != list(CLASSES):
        raise ValueError(f'class_order must be {list(CLASSES)}')
    if manifest.get('source_label_mapping') != SOURCE_LABEL_MAPPING:
        raise ValueError('source_label_mapping must state the exact five-class taxonomy mapping')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=('train', 'evaluate'))
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--trees', type=int, default=80)
    parser.add_argument('--epochs', type=int, default=8)
    parser.add_argument('--batch-size', type=int, default=512)
    parser.add_argument('--trust-local-artifacts', action='store_true',
                        help='Only load artifacts you trained locally; pickle can execute code.')
    args = parser.parse_args()
    if min(args.trees, args.epochs, args.batch_size) < 1:
        parser.error('trees, epochs and batch-size must be positive')
    if args.stage == 'train':
        common.train(args, classes=CLASSES, code_paths=CODE_PATHS, manifest_check=check_manifest)
    else:
        common.evaluate(args, classes=CLASSES, code_paths=CODE_PATHS, manifest_check=check_manifest,
                        require_test_class_coverage=True)


if __name__ == '__main__':
    main()
