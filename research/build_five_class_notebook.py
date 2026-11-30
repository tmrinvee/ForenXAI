#!/usr/bin/env python3
"""Build the five-class research notebook; no model metrics are invented."""
from pathlib import Path
import nbformat as nbf

notebook = nbf.v4.new_notebook()
notebook.metadata['kernelspec'] = {'display_name': 'Python 3', 'language': 'python', 'name': 'python3'}
notebook.metadata['language_info'] = {'name': 'python', 'version': '3'}
md, code = nbf.v4.new_markdown_cell, nbf.v4.new_code_cell
notebook.cells = [
md('''# Five-class network-traffic study

Proposed classes: **Benign**, **DoS**, **DDoS**, **Brute Force**, and **Reconnaissance**. This scope retains four attack categories; it does not establish detection of other attacks. An unknown attack is not necessarily benign.

This notebook is a runnable research workflow, not a completed experiment. Candidate associations below are unverified. A smaller taxonomy does not establish which class count gives the best performance.'''),
code('''from pathlib import Path
import json, sys, subprocess
import pandas as pd
import matplotlib.pyplot as plt

ROOT = Path.cwd().resolve()
if ROOT.name == 'research':
    ROOT = ROOT.parent
if not (ROOT / 'backend').is_dir():
    raise RuntimeError('Start Jupyter from the project root or its research directory')
BACKEND = ROOT / 'backend'
sys.path.insert(0, str(ROOT / 'research'))
MANIFEST = ROOT / 'research' / 'five_class_study_manifest.json'
RUN_DIR = BACKEND / 'research' / 'runs' / 'five_class_study'
FIGURES = ROOT / 'research' / 'study_figures' / 'five_class_study'
SHAP_DIR = ROOT / 'research' / 'study_figures' / 'five_class_shap'
PYTHON = BACKEND / '.venv' / ('Scripts/python.exe' if sys.platform == 'win32' else 'bin/python')
print('Project:', ROOT)
print('Manifest present:', MANIFEST.is_file())
print('Frozen result present:', (RUN_DIR / 'frozen.json').is_file())'''),
md('''## Data availability—not classifier performance

The following counts are **candidate associations**, not verified ground truth or training samples. They cover only the previously audited subset, not the entire approved corpus. Capture counts are upper bounds on independent groups. The MAC DoS capture includes unsupported traffic. Reconnaissance is a systematic sample of one capture, whereas the other entries cover the earlier ten-capture audit; their counts are not directly comparable.'''),
code('''feasibility = json.loads((ROOT / 'research' / 'FIVE_CLASS_FEASIBILITY.json').read_text())
print(json.dumps(feasibility, indent=2))'''),
code('''support = feasibility['class_support']
names = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
counts = [support[name]['unverified_candidate_flows'] for name in names]
fig, ax = plt.subplots(figsize=(12, 5))
bars = ax.bar(names, counts, color=['#4b9d8c', '#dc9657', '#cf755e', '#6e8abd', '#8a75ad'])
ax.set_yscale('log'); ax.set_ylim(100, max(counts) * 6)
ax.set_ylabel('Candidate flow matches (log scale)')
ax.set_title('UNVERIFIED candidate associations — different TII audit subsets')
for bar, count, name in zip(bars, counts, names):
    ax.annotate(f"{count:,} {'sampled' if name == 'Reconnaissance' else 'candidates'}\\n≤{support[name]['captures_upper_bound']} captures",
                (bar.get_x() + bar.get_width()/2, count), ha='center', va='bottom')
ax.tick_params(axis='x', rotation=15)
fig.text(.5, .01, 'DoS includes 30 known unsupported flows; Reconnaissance is a systematic sample.',
         ha='center', fontsize=9)
fig.tight_layout(rect=(0, .06, 1, 1))
audit_dir = ROOT / 'research' / 'study_figures' / 'five_class_data_audit'
audit_dir.mkdir(parents=True, exist_ok=True)
for ext in ('png', 'svg'):
    fig.savefig(audit_dir / f'unverified_candidate_support.{ext}', dpi=200, bbox_inches='tight')
plt.close(fig)
from IPython.display import display, Image
display(Image(filename=str(audit_dir / 'unverified_candidate_support.png')))
print('Audit figure only — not a classifier performance result.')'''),

md('''## Study design and mathematics

Before training, verify source labels and packet-to-flow membership, use the same validated extractor and preprocessing, and assign related captures to disjoint train, validation, and internal-test groups. Reserve approved external captures. Record class support; do not silently map unsupported attack families to one of these five labels.

For class $k$, $P_k=TP_k/(TP_k+FP_k)$, $R_k=TP_k/(TP_k+FN_k)$ and $F1_k=2P_kR_k/(P_k+R_k)$. The selection metric is $\\operatorname{MacroF1}=(F1_{Benign}+F1_{DoS}+F1_{DDoS}+F1_{BruteForce}+F1_{Reconnaissance})/5$. The benign false-positive rate is the count of benign flows predicted as any of the four attacks divided by the number of benign flows. When a denominator is zero, the corresponding rate is undefined; the runner uses a zero convention for unsupported classes in the all-class macro-F1 and reports class support separately.

Train Random Forest, XGBoost, MLP, CNN and LSTM under the fixed protocol. Rank their original versions using validation macro-F1. Try the two predefined class-weight modifications on the first-ranked model; only if neither improves it, try the second-ranked model. Freeze the chosen model before looking at internal or external test scores. CNN and LSTM operate on feature vectors, not packet sequences. Different class counts require a common test/coarsening protocol before metrics can be compared.'''),
md('''## Train and evaluate

Create the independently reviewed manifest described in `backend/research/FIVE_CLASS_EXPERIMENT.md`. Set the flags deliberately only when the inputs are ready. The output directory must be new or empty. Evaluation loads locally produced pickle artifacts, so trust only a run you created yourself.'''),
code('''TRAIN = False
EVALUATE_FROZEN = False
if TRAIN:
    if not MANIFEST.is_file():
        raise FileNotFoundError(f'Reviewed manifest required: {MANIFEST}')
    subprocess.run([str(PYTHON), '-m', 'research.five_class_experiment', 'train',
                    '--manifest', str(MANIFEST), '--output', str(RUN_DIR)], cwd=BACKEND, check=True)
else:
    print('Training skipped. Set TRAIN=True only after the reviewed manifest and data are ready.')
if EVALUATE_FROZEN:
    subprocess.run([str(PYTHON), '-m', 'research.five_class_experiment', 'evaluate',
                    '--manifest', str(MANIFEST), '--output', str(RUN_DIR),
                    '--trust-local-artifacts'], cwd=BACKEND, check=True)
else:
    print('Held-out evaluation skipped.')'''),
md('''## Model statistics and comparison figures

This cell reads the frozen results and generates five baseline charts, candidate comparisons, confusion matrices, and tables. Held-out figures appear only when linked evaluation records are present. The helper checks metric arithmetic and freeze linkage; these checks do not establish ground truth or extractor validity.'''),
code('''from five_class_figures import generate
if not (RUN_DIR / 'frozen.json').is_file():
    print('No trained five-class results exist; performance figures are skipped.')
elif FIGURES.exists():
    print('Figure directory already exists:', FIGURES, 'Choose a new output directory to regenerate.')
else:
    print(generate(RUN_DIR, FIGURES))'''),
code('''from IPython.display import display, Image
if FIGURES.exists():
    for filename in sorted(FIGURES.glob('*five_model_comparison.png')):
        print(filename.name)
        display(Image(filename=str(filename)))
else:
    print('No model comparison figures to display yet.')'''),
md('''## SHAP explainability

For a selected Random Forest or XGBoost model, run the five-class TreeSHAP helper only after the model and preprocessing are frozen and reviewed. It checks that SHAP contributions reconstruct each class output. SHAP explains model output under its assumptions, not causation. Neural-model SHAP requires a separate validated method.'''),
code('''RUN_SHAP = False
if RUN_SHAP:
    if not (RUN_DIR / 'frozen.json').is_file():
        raise FileNotFoundError('Train and review the model first')
    subprocess.run([str(PYTHON), '-m', 'research.five_class_tree_shap',
                    '--manifest', str(MANIFEST), '--run', str(RUN_DIR), '--split', 'validation',
                    '--output', str(SHAP_DIR), '--trust-local-artifacts'], cwd=BACKEND, check=True)
else:
    print('SHAP skipped until a reviewed tree model exists.')'''),
md('''## Current limitations

The installed desktop model is not converted by this notebook. Real labels, independent grouping, full extractor and cross-platform validation, actual model evaluation, and application integration remain necessary. Do not present synthetic software-test results or audit counts as thesis model performance.''')]
out = Path(__file__).with_name('FIVE_CLASS_STUDY.ipynb')
nbf.write(notebook, out)
print(out)
