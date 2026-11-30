#!/usr/bin/env python3
"""Build and execute the saved exploratory five-model notebook in process.

This builder reads existing run artifacts and does not establish independent
performance. It uses the project environment and may train missing original
exploratory artifacts as described in the corresponding notebook cells.
Use --output to write a separate copy.
"""
from pathlib import Path
import argparse
import os
import nbformat as nbf
from IPython.core.interactiveshell import InteractiveShell
from IPython.utils.capture import capture_output

for key in ('OPENBLAS_NUM_THREADS', 'OMP_NUM_THREADS', 'MKL_NUM_THREADS'):
    os.environ.setdefault(key, '1')
os.environ.setdefault('MPLBACKEND', 'Agg')
root = Path(__file__).resolve().parent.parent
os.chdir(root)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', type=Path, default=root / 'research/EXPLORATORY_FIVE_MODEL_COMPARISON.ipynb')
args = parser.parse_args()
# Cell text kept in sync with the distributed notebook, including all caveats.
CELL_SPECS = [('markdown',
  '# Exploratory five-model comparison: five network-traffic classes\n'
  '\n'
  'This notebook runs five actual classifiers on a **provisional TII-SSRC-23 sample** and shows their '
  'measured statistics. The target labels are Benign, DoS, DDoS, Brute Force and Reconnaissance. It is an '
  'engineering diagnostic, not the planned final experiment.\n'
  '\n'
  '**Read this before interpreting any number:** packet-to-flow label links and the common extractor are not '
  'fully verified; the reconnaissance sample comes from one capture; and the train, validation and test '
  'partitions contain flows from the same captures. Those partitions are **not independent '
  'capture/session-level tests**. Results can be inflated by related flows, source artifacts or leakage and '
  'cannot establish generalization, thesis performance, a reliable forensic finding, or readiness for '
  'desktop deployment. Source matching does not independently verify the attack labels. This exploratory use '
  'of the provisional extractor does not establish the requested validated common-extractor protocol. '
  'External datasets remain reserved and are not evaluated here.\n'
  '\n'
  'The comparison may not produce the desired ranking or improvement. Display the actual outcome and its '
  'limitations.'),
 ('code',
  'from pathlib import Path\n'
  'import sys, subprocess, json, os, hashlib\n'
  'import pandas as pd\n'
  'from IPython.display import display, Image\n'
  '\n'
  'ROOT = Path.cwd().resolve()\n'
  "if ROOT.name == 'research':\n"
  '    ROOT = ROOT.parent\n'
  "if not (ROOT / 'backend' / 'research').is_dir():\n"
  "    raise RuntimeError('Start Jupyter from the project root or the research directory.')\n"
  "BACKEND = ROOT / 'backend'\n"
  "PYTHON = BACKEND / '.venv' / ('Scripts/python.exe' if sys.platform == 'win32' else 'bin/python')\n"
  'if not PYTHON.is_file():\n'
  "    raise FileNotFoundError(f'The project environment was not found: {PYTHON}')\n"
  "DATA = ROOT / 'research' / 'exploratory_five_class'\n"
  "RESULTS = DATA / 'model_results'\n"
  "print('Project root:', ROOT)\n"
  "print('Project Python:', PYTHON)\n"
  "print('Candidate data exists:', (DATA / 'candidate_flows.csv').is_file())\n"
  "print('Comparison exists:', (RESULTS / 'comparison.csv').is_file())"),
 ('markdown',
  '## 1. Assemble the provisional flow sample\n'
  '\n'
  'The assembly script reads locally stored, PCAP-derived feature rows and provisional source-record '
  'matches. It does not turn those matches into independently verified labels. See its '
  '`candidate_metadata.json` for the actual inputs, class support, exclusion rules and hashes. Keep the '
  'source data available in their recorded locations.'),
 ('code',
  "if not ((DATA / 'candidate_flows.csv').is_file() and (DATA / 'candidate_metadata.json').is_file()):\n"
  "    print('Building candidate dataset; existing candidate files are not overwritten.')\n"
  "    subprocess.run([str(PYTHON), str(BACKEND / 'research' / 'exploratory_five_class_data.py'),\n"
  "                    '--output', str(DATA)], cwd=ROOT, check=True)\n"
  "metadata = json.loads((DATA / 'candidate_metadata.json').read_text())\n"
  'print(json.dumps(metadata, indent=2))'),
 ('markdown',
  '## 2. Train and evaluate five classifiers\n'
  '\n'
  'The executable program caps the number of sampled flows per class before splitting, so the resulting '
  'class proportions do not represent real-world prevalence. It fixes its random seed and within-capture '
  'partitions, keeps exact matching feature vectors together, and records its settings with the output. '
  'Similar flows may still occur in different partitions. When outputs already exist, this cell shows the '
  'saved run; a new run must use a fresh output path. Model selection and modified candidates are based on '
  'validation, not on the displayed test results. The default is a small diagnostic budget of 32 trees for '
  'tree models and four epochs for neural models, with no comparable tuning; weak neural scores may reflect '
  'insufficient training. Inspect the runner and saved metadata for the exact classifiers, hyperparameters, '
  'sample sizes and selection logic. Any held-out rows here are only **flow-held-out**, not independent '
  'captures.'),
 ('code',
  '# A missing run is trained when this cell is executed. It can take several minutes.\n'
  '# To retrain, change RESULTS to a new empty path and run this cell again.\n'
  "if not (RESULTS / 'comparison.csv').is_file():\n"
  "    subprocess.run([str(PYTHON), '-m', 'research.exploratory_five_models',\n"
  "                    '--data-dir', str(DATA), '--output', str(RESULTS)], cwd=BACKEND, check=True)\n"
  'else:\n'
  "    print('Reading existing run:', RESULTS)\n"
  '\n'
  'def digest(path):\n'
  '    hasher = hashlib.sha256()\n'
  "    with path.open('rb') as stream:\n"
  "        for block in iter(lambda: stream.read(1024 * 1024), b''):\n"
  '            hasher.update(block)\n'
  '    return hasher.hexdigest()\n'
  "run_info = json.loads((RESULTS / 'metrics.json').read_text())\n"
  "if digest(DATA / 'candidate_flows.csv') != run_info['input_sha256'] or digest(DATA / "
  "'candidate_metadata.json') != run_info['metadata_sha256']:\n"
  "    raise RuntimeError('Current data do not match the saved run. Choose a fresh result directory and "
  "rerun training.')\n"
  "print('Saved run matches the current candidate data and metadata hashes.')\n"
  "print('Run directory:', RESULTS)"),
 ('markdown',
  '## 3. Observed model statistics\n'
  '\n'
  'All values below are computed from this run, not projected targets. For each class, precision is '
  '$TP/(TP+FP)$, recall is $TP/(TP+FN)$, and $F1=2PR/(P+R)$. Macro-F1 averages the five class F1 scores. The '
  'benign false-positive rate, when reported, is benign flows predicted as one of the attack classes divided '
  'by all benign flows. Inspect class counts and the confusion matrix alongside aggregate values; do not '
  'compare these numbers with independently tested models as if the protocols were equivalent.'),
 ('code',
  "comparison = pd.read_csv(RESULTS / 'comparison.csv')\n"
  "print('Exploratory within-capture split — unverified labels and extractor')\n"
  'display(comparison)\n'
  "metrics_path = RESULTS / 'metrics.json'\n"
  'if metrics_path.is_file():\n'
  '    metrics = json.loads(metrics_path.read_text())\n'
  "    print('Warning:', metrics['warning'])\n"
  "    print('Selected model:', metrics['selected'])\n"
  "    print('Baseline ranking:', ', '.join(metrics['baseline_ranking']))\n"
  "    print('Split method:', metrics['split_method'])\n"
  "    print('Training budget:', metrics['configuration']['trees'], 'trees /', "
  "metrics['configuration']['epochs'], 'neural epochs')\n"
  "    print('Each additional benign error changes the benign false-positive rate by 1 / benign test "
  "support; inspect that support below.')\n"
  "    print('Per-class split counts:')\n"
  "    display(pd.DataFrame(metrics['split_class_counts']))\n"
  "    print('Selected model: per-class agreement on flow-held-out test rows')\n"
  "    display(pd.DataFrame(metrics['models'][metrics['selected']]['test']['per_class']).T)\n"
  "    print('Full run metadata and metrics:', metrics_path)"),
 ('markdown',
  '## 4. Figures generated from this run\n'
  '\n'
  'The plots describe this limited dataset and split only. The selected-model comparison shows the observed '
  'result, including if modification does not improve the baseline. The displayed figures and the `.svg` '
  'versions in the output directory are created from the actual results.'),
 ('code',
  "figure_dir = RESULTS / 'figures'\n"
  'figure_files = [\n'
  "    '01_validation_baselines.png',\n"
  "    '02_test_baselines.png',\n"
  "    '03_selection_comparison.png',\n"
  "    '04_selected_confusion_matrix.png',\n"
  ']\n'
  'for filename in figure_files:\n'
  '    path = figure_dir / filename\n'
  '    if path.is_file():\n'
  "        print(path.name, '— exploratory, flow-level split')\n"
  '        display(Image(filename=str(path)))\n'
  '    else:\n'
  "        print('Figure not available:', path)"),
 ('markdown',
  '## 5. Follow-up XGBoost tuning\n'
  '\n'
  'This follow-up changes XGBoost hyperparameters, not its learning algorithm. Eight configurations were '
  'trained on the **same training rows** as the original XGBoost; the original and each candidate were '
  'compared by macro-F1 on the same previously inspected validation split. The original wins ties. The prior '
  '32-tree baseline had a smaller training budget. Repeated tuning against this validation set can overfit '
  'it, and the validation and training flows share captures. Labels and the extractor remain unverified. '
  'These results therefore do not demonstrate performance on independent captures or establish a new '
  'algorithm. The original five-model output above remains a record of the earlier run.\n'
  '\n'
  'The next cell reads the saved experiment; if it is missing, it runs the follow-up in a new empty output '
  'directory. It checks the input artifact hashes before displaying results. To retrain without overwriting '
  'evidence, change `FOLLOWUP` to a new directory and run the cells again. The follow-up selects a candidate '
  'using validation only.'),
 ('code',
  "FOLLOWUP = DATA / 'xgb_followup'\n"
  "if not (FOLLOWUP / 'metrics.json').is_file():\n"
  "    subprocess.run([str(PYTHON), '-m', 'research.exploratory_xgboost_followup',\n"
  "                    '--data-dir', str(DATA), '--prior', str(RESULTS), '--output', str(FOLLOWUP)],\n"
  '                   cwd=BACKEND, check=True)\n'
  "followup = json.loads((FOLLOWUP / 'metrics.json').read_text())\n"
  'checks = {\n'
  "    DATA / 'candidate_flows.csv': followup['dataset_sha256'],\n"
  "    RESULTS / 'split_assignments.csv': followup['split_sha256'],\n"
  "    RESULTS / 'preprocessor.joblib': followup['preprocessor_sha256'],\n"
  "    RESULTS / 'xgboost__original.joblib': followup['baseline']['sha256'],\n"
  "    FOLLOWUP / 'selected_xgboost.joblib': followup['selected_model_sha256'],\n"
  '}\n'
  'for path, expected in checks.items():\n'
  '    if digest(path) != expected:\n'
  "        raise RuntimeError(f'Artifact does not match the recorded hash: {path}')\n"
  "print(followup['warning'])\n"
  "print('Selection rule:', followup['selection_rule'])\n"
  "print('Train/validation rows:', followup['partition_sizes'])\n"
  "print('Selected trial (0 = original):', followup['selected_trial'])\n"
  'print(\'Validation macro-F1 change:\', f"{100 * '
  'followup[\'improvement_vs_baseline_validation_macro_f1\']:+.3f} percentage points")\n'
  "trials = pd.read_csv(FOLLOWUP / 'trials.csv')\n"
  "display(trials.sort_values('validation_macro_f1', ascending=False).reset_index(drop=True))"),
 ('code',
  "baseline_val = followup['baseline']['validation']\n"
  "trial_id = followup['selected_trial']\n"
  'selected_val = baseline_val if trial_id == 0 else next(\n'
  "    row['validation'] for row in followup['trials'] if row['trial'] == trial_id)\n"
  'summary = pd.DataFrame([\n'
  "    {'Model': 'Original XGBoost', 'Validation macro-F1': baseline_val['macro_f1_all_manifest_classes'],\n"
  "     'Validation accuracy': baseline_val['accuracy'], 'Benign false-positive rate': "
  "baseline_val['benign_as_attack_false_positive_rate'],\n"
  "     'Benign false positives': baseline_val['benign_predicted_as_attack'], 'Benign support': "
  "baseline_val['benign_support']},\n"
  "    {'Model': f'Selected trial {trial_id}' if trial_id else 'Original retained',\n"
  "     'Validation macro-F1': selected_val['macro_f1_all_manifest_classes'], 'Validation accuracy': "
  "selected_val['accuracy'],\n"
  "     'Benign false-positive rate': selected_val['benign_as_attack_false_positive_rate'],\n"
  "     'Benign false positives': selected_val['benign_predicted_as_attack'], 'Benign support': "
  "selected_val['benign_support']},\n"
  '])\n'
  "print('Exploratory validation comparison (fractions, not percentages):')\n"
  'display(summary)\n'
  "print('Selected candidate: class-level validation metrics against candidate labels:')\n"
  "display(pd.DataFrame(selected_val['per_class']).T)\n"
  "print('Benign false-positive rate uses only', baseline_val['benign_support'], 'benign validation "
  "flows.')"),
 ('code',
  'import matplotlib.pyplot as plt\n'
  'import numpy as np\n'
  "figure_dir = FOLLOWUP / 'figures'\n"
  'figure_dir.mkdir(exist_ok=True)\n'
  'labels = [\'Original\'] + [f"Trial {int(n)}" for n in trials[\'trial\']]\n'
  "values = [baseline_val['macro_f1_all_manifest_classes']] + trials['validation_macro_f1'].tolist()\n"
  'fig, axes = plt.subplots(1, 2, figsize=(14, 5.2))\n'
  "colors = ['#118856' if (i == 0 and trial_id == 0) or (i > 0 and int(trials.iloc[i-1]['trial']) == "
  'trial_id)\n'
  "          else '#3466bf' for i in range(len(labels))]\n"
  'axes[0].bar(labels, values, color=colors)\n'
  'axes[0].set_ylim(0, 1.05)\n'
  "axes[0].set_ylabel('Validation macro-F1')\n"
  "axes[0].set_title('Original and tuned configurations')\n"
  "axes[0].tick_params(axis='x', rotation=45)\n"
  'delta = 100 * (np.array(values) - values[0])\n'
  'axes[1].bar(labels, delta, color=colors)\n'
  "axes[1].axhline(0, color='#333333', linewidth=.8)\n"
  "axes[1].set_ylabel('Macro-F1 difference from original (percentage points)')\n"
  "axes[1].set_title('Change relative to original')\n"
  "axes[1].tick_params(axis='x', rotation=45)\n"
  "fig.suptitle('EXPLORATORY validation — unverified labels, shared captures')\n"
  'fig.tight_layout()\n'
  "for ext in ('png', 'svg'):\n"
  "    fig.savefig(figure_dir / f'xgboost_validation_tuning.{ext}', dpi=180, bbox_inches='tight')\n"
  'plt.close(fig)\n'
  "display(Image(filename=str(figure_dir / 'xgboost_validation_tuning.png')))\n"
  "print('Saved figure:', figure_dir / 'xgboost_validation_tuning.png')\n"
  "print('Saved vector figure:', figure_dir / 'xgboost_validation_tuning.svg')"),
 ('markdown',
  '## 6. Descriptive comparison on the previously inspected test rows\n'
  '\n'
  'After validation-based selection, a separate audit compared the original and selected models on the '
  'earlier within-capture test rows. This test had **already been inspected**, shares captures with the '
  'training set, and uses unverified labels and features from an extractor with known defects. It is a '
  'descriptive check, not an independent final evaluation. The selected configuration is not reselected from '
  'test results. Changes in accuracy, macro-F1, class recall and false positives can point in different '
  'directions; inspect all of them.'),
 ('code',
  "audit_path = FOLLOWUP / 'test_metrics.json'\n"
  'if not audit_path.is_file():\n'
  "    subprocess.run([str(PYTHON), '-m', 'research.verify_xgboost_followup',\n"
  "                    '--data-dir', str(DATA), '--prior', str(RESULTS), '--followup', str(FOLLOWUP),\n"
  "                    '--output', str(audit_path)], cwd=BACKEND, check=True)\n"
  'audit = json.loads(audit_path.read_text())\n'
  "if audit['selected_trial'] != followup['selected_trial']:\n"
  "    raise RuntimeError('Test audit corresponds to a different selected trial.')\n"
  "for current in (FOLLOWUP / 'selected_xgboost.joblib', FOLLOWUP / 'metrics.json'):\n"
  "    recorded = [v for k, v in audit['input_sha256'].items() if Path(k).name == current.name]\n"
  '    if len(recorded) != 1 or digest(current) != recorded[0]:\n'
  "        raise RuntimeError(f'Test audit does not match current follow-up artifact: {current}')\n"
  "print(audit['scope'])\n"
  "print(audit['selection'])\n"
  "test = audit['results']['test']\n"
  'test_summary = []\n'
  "for name in ('original', 'selected'):\n"
  '    result = test[name]\n'
  "    test_summary.append({'Model': name.title(), 'Test macro-F1': "
  "result['macro_f1_all_manifest_classes'],\n"
  "                         'Test accuracy': result['accuracy'], 'Benign false-positive rate': "
  "result['benign_as_attack_false_positive_rate'],\n"
  "                         'Benign false positives': result['benign_predicted_as_attack'], 'Benign "
  "support': result['benign_support'],\n"
  "                         'DoS predicted benign': result['confusion_matrix'][1][0]})\n"
  'display(pd.DataFrame(test_summary))\n'
  "print('Class recall against candidate labels:')\n"
  "display(pd.DataFrame({name: {c: values['recall'] for c, values in test[name]['per_class'].items()}\n"
  "                      for name in ('original', 'selected')}))\n"
  "print('Paired correctness counts:', audit['paired_correctness']['test'])"),
 ('code',
  "classes = audit['class_order']\n"
  'positions = np.arange(len(classes))\n'
  'width = .37\n'
  'fig, axes = plt.subplots(1, 2, figsize=(14, 5.3))\n'
  "for offset, name, color in [(-width/2, 'original', '#3466bf'), (width/2, 'selected', '#118856')]:\n"
  '    results = test[name]\n'
  "    metrics = [results['macro_f1_all_manifest_classes'], results['accuracy'], "
  "results['benign_as_attack_false_positive_rate']]\n"
  '    axes[0].bar(np.arange(3) + offset, metrics, width, label=name.title(), color=color)\n'
  "    axes[1].bar(positions + offset, [results['per_class'][c]['recall'] for c in classes], width, "
  'label=name.title(), color=color)\n'
  "axes[0].set_xticks(np.arange(3), ['Macro-F1', 'Accuracy', 'Benign FPR'])\n"
  "axes[0].set_ylabel('Fraction')\n"
  'axes[0].set_ylim(0, 1.05)\n'
  "axes[0].set_title('Previously inspected test rows')\n"
  'axes[0].legend()\n'
  "axes[1].set_xticks(positions, classes, rotation=28, ha='right')\n"
  'axes[1].set_ylim(0, 1.05)\n'
  "axes[1].set_ylabel('Recall against candidate labels')\n"
  "axes[1].set_title('Class-level recall')\n"
  'axes[1].legend()\n'
  "fig.suptitle('DESCRIPTIVE ONLY — unverified labels; shared captures')\n"
  'fig.tight_layout()\n'
  "for ext in ('png', 'svg'):\n"
  "    fig.savefig(figure_dir / f'xgboost_inspected_test_comparison.{ext}', dpi=180, bbox_inches='tight')\n"
  'plt.close(fig)\n'
  "display(Image(filename=str(figure_dir / 'xgboost_inspected_test_comparison.png')))\n"
  "print('Saved figures:', figure_dir / 'xgboost_inspected_test_comparison.png', 'and .svg')"),
 ('markdown',
  '## 7. Training-only cross-validation: original and previously modified XGBoost\n'
  '\n'
  'This prespecified comparison evaluates the original 32-tree configuration and the previously selected '
  '128-tree configuration on five folds of the **original training rows only**. It does not score the '
  'earlier validation or test rows. Exact feature-vector groups remain within one fold, while the imputer '
  'and scaler are fit independently within each fold. The modified configuration was selected earlier using '
  'validation results; the analysis was performed after earlier test results were inspected. Folds share '
  'captures, and their overlapping training sets make the fold results correlated.\n'
  '\n'
  '**Exploratory results only:** labels remain unverified; the extractor has known defects; and the folds '
  'are not independent sessions or captures. Each fold contains only 40–41 benign rows. The same samples '
  'were chosen with an artificial class cap, so accuracy and false-positive results are not deployment '
  'estimates. The original was a small-budget baseline, not an extensively tuned XGBoost. [Standalone figure '
  'and reproducibility details](exploratory_five_class/training_cv_original_vs_previous/README.md).'),
 ('code',
  "CV = DATA / 'training_cv_original_vs_previous'\n"
  "cv = json.loads((CV / 'metrics.json').read_text())\n"
  "print(cv['warning'])\n"
  "print('Original training rows:', cv['rows'], '| class counts:', cv['train_class_counts'])\n"
  "print('Five-fold comparison on training rows (percent):')\n"
  'cv_summary = pd.DataFrame({\n'
  "    'Original': {name: cv['summary']['original'][metric]['mean'] * 100 for name, metric in [\n"
  "        ('Macro-F1', 'macro_f1_all_manifest_classes'), ('Accuracy', 'accuracy'),\n"
  "        ('Benign false-positive rate', 'benign_as_attack_false_positive_rate')]},\n"
  "    'Modified': {name: cv['summary']['previous_validation_selected'][metric]['mean'] * 100 for name, "
  'metric in [\n'
  "        ('Macro-F1', 'macro_f1_all_manifest_classes'), ('Accuracy', 'accuracy'),\n"
  "        ('Benign false-positive rate', 'benign_as_attack_false_positive_rate')]},\n"
  '})\n'
  'display(cv_summary.round(3))\n'
  "cv_folds = pd.DataFrame([{'Fold': r['fold'], 'Model': r['model'],\n"
  "    'Macro-F1 (%)': 100 * r['macro_f1_all_manifest_classes'],\n"
  "    'Benign FPR (%)': 100 * r['benign_as_attack_false_positive_rate'],\n"
  "    'Benign support': r['benign_support']} for r in cv['fold_results']])\n"
  'display(cv_folds.round(3))\n'
  "print('Figure:', CV / 'training_cv_comparison.png')\n"
  "display(Image(filename=str(CV / 'training_cv_comparison.png')))"),
 ('markdown',
  '## 8. Expanded-training XGBoost: descriptive comparison\n'
  '\n'
  'This follow-up trains a modified XGBoost on **46,145 flows**, while the original XGBoost was trained on '
  '**9,803 flows**. Its selection was based on the reused validation rows before the recorded test audit. '
  'The data size and hyperparameters both changed, so this comparison **cannot attribute the observed '
  'differences to the model settings alone**. It is not an apples-to-apples comparison of algorithm '
  'changes.\n'
  '\n'
  'The rows in both validation and test were inspected in earlier experiments, and both splits share '
  'captures with training. The audit found no overlapping row identities or exact feature hashes between '
  'expanded training and those held-out rows, but that does not remove related-flow or capture leakage. '
  'Labels are unverified and the extractor has known defects. This is an exploratory description, not '
  'evidence of generalization or operational performance. The test contains only 68 benign flows, so one '
  'additional false alarm changes its benign false-positive rate by about 1.47 percentage points.\n'
  '\n'
  'The following cells display the selection record, both aggregate and per-class results, and the confusion '
  'matrices. The test results are presented descriptively and are **not used for further model selection**. '
  'The figure uses the recorded results: '
  '[PNG](exploratory_five_class/xgb_expanded/expanded_test_comparison.png) · '
  '[SVG](exploratory_five_class/xgb_expanded/expanded_test_comparison.svg).'),
 ('code',
  "EXPANDED = DATA / 'xgb_expanded'\n"
  "expanded_run = json.loads((EXPANDED / 'metrics.json').read_text())\n"
  "expanded_audit = json.loads((EXPANDED / 'independent_audit.json').read_text())\n"
  "print(expanded_audit['warning'])\n"
  "print('Selection method:', expanded_run['selection_rule'])\n"
  'print(\'Training flows: original 9,803; modified\', f"{expanded_run[\'training_count\']:,}")\n'
  "print('Expanded training class counts:', expanded_run['training_counts'])\n"
  "print('Held-out row identity overlaps:', expanded_audit['identity_overlap_count'],\n"
  "      '| exact feature-hash overlaps:', expanded_audit['feature_hash_overlap_count'])\n"
  'aggregate = []\n'
  'per_class = []\n'
  "for part in ('validation', 'test'):\n"
  "    for model, label in [('original', 'Original'), ('expanded_selected', 'Modified, expanded "
  "training')]:\n"
  "        r = expanded_audit['results'][part][model]\n"
  "        aggregate.append({'Split': part, 'Model': label, 'Rows': r['rows'],\n"
  "            'Accuracy (%)': 100*r['accuracy'], 'Macro-F1 (%)': 100*r['macro_f1_all_manifest_classes'],\n"
  "            'Benign FPR (%)': 100*r['benign_as_attack_false_positive_rate'],\n"
  "            'Benign as attack': r['benign_predicted_as_attack'], 'Benign support': r['benign_support'],\n"
  "            'Attack as benign': sum(row[0] for row in r['confusion_matrix'][1:])})\n"
  "        for name, c in r['per_class'].items():\n"
  "            per_class.append({'Split': part, 'Model': label, 'Class': name, 'Support': c['support'],\n"
  "                'Precision (%)': 100*c['precision'], 'Recall (%)': 100*c['recall'], 'F1 (%)': "
  "100*c['f1']})\n"
  "print('Aggregate results; these are not independent capture-level estimates:')\n"
  'display(pd.DataFrame(aggregate).round(3))\n'
  "print('Per-class results:')\n"
  'display(pd.DataFrame(per_class).round(3))\n'
  "print('Test confusion matrices (rows = candidate labels; columns = predictions):')\n"
  "class_names = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']\n"
  "for model, label in [('original', 'Original'), ('expanded_selected', 'Modified, expanded training')]:\n"
  '    print(label)\n'
  "    display(pd.DataFrame(expanded_audit['results']['test'][model]['confusion_matrix'],\n"
  '                         index=class_names, columns=class_names))\n'
  "print('Test figure:', EXPANDED / 'expanded_test_comparison.png')\n"
  "display(Image(filename=str(EXPANDED / 'expanded_test_comparison.png')))"),
 ('markdown',
  '## Interpretation and next steps\n'
  '\n'
  'These are provisional experimental numbers. Before a thesis claim or deploying a model, establish '
  'verified PCAP-to-flow labels, a validated and fixed common extractor, independently documented '
  'capture/session groups with appropriate class coverage, and a frozen group-disjoint evaluation protocol. '
  'Compare baselines and modifications under that protocol and report actual results, including when the '
  'intended modification does not improve performance. The notebook normally reads saved results; '
  'if a run is missing, its training cell can recreate it. The notebook does not install the desktop model.')]
CELL_SPECS[-1:-1] = [
 ('markdown',
  "## 9. Five-class TreeSHAP on the expanded XGBoost model\n\n"
  "This explains the **saved exploratory expanded XGBoost**, using its original saved imputer, scaler, "
  "and ordered features. A reproducible uniform sample of 1,024 previously inspected validation flows "
  "is used. The validation and training rows share captures, and the candidate labels and extractor "
  "are not verified. These are explanations of a model's outputs, not validated attack findings, causal "
  "explanations, or evidence of performance on new captures. The sampled class distribution is artificial; "
  "the benign count is small.\n\n"
  r"For flow $i$ and class $c$, TreeSHAP verifies $m_{ic}=\phi_{0c}+\sum_j\phi_{ijc}$ in raw margin "
  r"space. Probabilities are recovered jointly by $p_{ic}=e^{m_{ic}}/\sum_k e^{m_{ik}}$; individual SHAP "
  "values are not probability changes. The global chart averages absolute contributions over the five "
  "class outputs and sampled flows; the local chart uses the first sampled flow's predicted class. "
  "Tree-path-dependent SHAP depends on the fitted trees and its background assumptions; correlated "
  "features and acquisition artifacts can affect attribution."),
 ('code',
  "import numpy as np, joblib\n"
  "SHAP_DIR = DATA / 'xgb_expanded_shap'\n"
  "if not (SHAP_DIR / 'shap_metadata.json').is_file():\n"
  "    subprocess.run([str(PYTHON), '-m', 'research.exploratory_expanded_shap', '--data-dir', str(DATA),\n"
  "                    '--output', str(SHAP_DIR), '--trust-local-artifacts'], cwd=BACKEND, check=True)\n"
  "shap_info = json.loads((SHAP_DIR / 'shap_metadata.json').read_text())\n"
  "for path, expected in shap_info['input_sha256'].items():\n"
  "    if digest(BACKEND / path) != expected: raise RuntimeError('SHAP input hash mismatch: ' + path)\n"
  "for name, expected in shap_info['output_sha256'].items():\n"
  "    if digest(SHAP_DIR / name) != expected: raise RuntimeError('SHAP output hash mismatch: ' + name)\n"
  "if digest(BACKEND / 'research/exploratory_expanded_shap.py') != shap_info['script_sha256']:\n"
  "    raise RuntimeError('SHAP script hash mismatch')\n"
  "sys.path.insert(0, str(BACKEND))\n"
  "from research.exploratory_expanded_shap import verify_explanations\n"
  "with np.load(SHAP_DIR / 'shap_values.npz', allow_pickle=False) as sh:\n"
  "    model = joblib.load(DATA / 'xgb_expanded' / 'selected.joblib')\n"
  "    actual_margins = model.predict(sh['scaled_features'], output_margin=True)\n"
  "    actual_probabilities = model.predict_proba(sh['scaled_features'])\n"
  "    errors = verify_explanations(sh['values'], sh['base_values'], actual_margins, actual_probabilities,\n"
  "                                 model.predict(sh['scaled_features']))\n"
  "print(shap_info['warning'])\n"
  "print('Explained:', shap_info['rows_explained'], 'of', shap_info['rows_available'], 'validation rows')\n"
  "print('Candidate label counts:', shap_info['sample_candidate_label_counts'])\n"
  "print('Maximum absolute margin / probability reconstruction errors:', errors)\n"
  "display(pd.read_csv(SHAP_DIR / 'feature_importance.csv').head(15).round(4))\n"
  "display(Image(filename=str(SHAP_DIR / 'global_feature_importance.png')))\n"
  "display(Image(filename=str(SHAP_DIR / 'local_first_flow.png')))"),
]
CELL_SPECS[-1:-1] = [
 ('markdown',
  '## 10. Complete five-class figure gallery\n\n'
  'The following cells regenerate publication-format PNG and SVG figures from the saved five-class '
  'experiment artifacts. They cover the five original baselines, all four initial class-weighted variants, '
  'all tuning and expanded-training trials, separate cross-validation and score-shift diagnostics, '
  'individual confusion matrices and per-class statistics, and TreeSHAP. Cells display the actual '
  'saved outputs; rerunning them does not retrain models. Figures are stored in '
  '`research/exploratory_five_class/paper_figures` alongside a source manifest.\n\n'
  '**Interpret all plots as exploratory.** Labels and the extractor are unverified and all test rows '
  'share captures with the original training set. Test results were inspected before later studies. '
  'Each validation and test partition has 68 benign examples; one benign error equals 1/68 or '
  'about 1.47 percentage points of benign FPR. The original tree budgets were 32 trees and the '
  'neural models were trained for only four epochs, with no comparable tuning. Expanded XGBoost '
  'used 46,145 rather than 9,803 training rows, so the contrast cannot isolate hyperparameter effects. '
  'Training-only CV and score shifting are separate diagnostic alternatives; score-shift selection '
  'reuses validation labels and the adjusted scores are not calibrated probabilities.'),
 ('code',
  "figure_script = ROOT / 'research' / 'five_class_paper_figures.py'\n"
  "subprocess.run([str(PYTHON), str(figure_script)], cwd=ROOT, check=True)\n"
  "PAPER_FIGURES = DATA / 'paper_figures'\n"
  "paper_manifest = json.loads((PAPER_FIGURES / 'manifest.json').read_text())\n"
  "print('Reproduced', len(paper_manifest), 'figure sets as PNG and SVG in', PAPER_FIGURES)\n"
  "display(pd.DataFrame(paper_manifest)[['figure', 'description']])"),
] + [
 ('code',
  f"entry = paper_manifest[{index}]\n"
  "print(entry['figure'] + ': ' + entry['description'])\n"
  "print('Source artifacts:', ', '.join(entry['sources']))\n"
  "display(Image(filename=str(PAPER_FIGURES / entry['png'])))")
 for index in range(23)
]
nb = nbf.v4.new_notebook(metadata={'kernelspec': {'display_name': 'Python 3', 'language': 'python', 'name': 'python3'},
                                     'language_info': {'name': 'python', 'version': '3'}})
nb.cells = [nbf.v4.new_markdown_cell(source) if kind == 'markdown' else nbf.v4.new_code_cell(source)
            for kind, source in CELL_SPECS]
shell = InteractiveShell.instance()
count = 0
for cell in nb.cells:
    if cell.cell_type != 'code':
        continue
    count += 1
    with capture_output(stdout=True, stderr=True, display=True) as captured:
        result = shell.run_cell(cell.source, store_history=False)
    if result.error_before_exec or result.error_in_exec:
        raise RuntimeError(f'Cell {count} failed: {result.error_before_exec or result.error_in_exec}\n{captured.stderr}')
    outputs = [nbf.v4.new_output('display_data', data=item.data, metadata=item.metadata) for item in captured.outputs]
    if captured.stdout:
        outputs.insert(0, nbf.v4.new_output('stream', name='stdout', text=captured.stdout))
    if captured.stderr:
        outputs.append(nbf.v4.new_output('stream', name='stderr', text=captured.stderr))
    cell.outputs = outputs
    cell.execution_count = count
nbf.validate(nb)
nbf.write(nb, args.output)
print(f'Wrote {args.output} with {count} executed code cells')
