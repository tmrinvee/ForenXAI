"""Build and execute the exploratory feature-engineering notebook in-process.

Only reads saved diagnostic aggregates; it never fits a model or infers labels.
Run from the project root with the backend environment.
"""
from pathlib import Path
import nbformat
from IPython.core.interactiveshell import InteractiveShell
from IPython.utils.capture import capture_output

root = Path(__file__).resolve().parents[1]
if Path.cwd().resolve() != root:
    raise SystemExit('Run this script from the project root')

md = nbformat.v4.new_markdown_cell
code = nbformat.v4.new_code_cell
cells = [
md('''# FORENXAI: five-class feature engineering and extractor audit

This notebook documents **exploratory feature engineering**, not model training or performance. It uses an artificial test capture, source-derived TII flow diagnostics, and a packet-coverage count from an approved NetsLab capture. The Java prototype is unvalidated; packet-to-flow labels, common feature semantics and platform compatibility remain unresolved. A feature that agrees on a small fixture is not thereby validated on all traffic.

Run all cells from within this project. PNG and SVG figures are written to `research/feature_figures/`. The app's current model and extractor are not changed by this notebook.'''),
code('''from pathlib import Path
import json
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from IPython.display import display, Image
ROOT = next((p for p in [Path.cwd(), *Path.cwd().parents] if (p / 'backend/research/nine_class_experiment.py').is_file()), None)
if ROOT is None:
    raise FileNotFoundError('Open this notebook inside the FORENXAI project.')
FIG = ROOT / 'research/feature_figures'
FIG.mkdir(exist_ok=True)
def save_plot(fig, name):
    fig.tight_layout(rect=(0, .10, 1, 1))
    for ext in ('png', 'svg'):
        fig.savefig(FIG / f'{name}.{ext}', dpi=300, bbox_inches='tight')
    plt.close(fig)
    display(Image(filename=str(FIG / f'{name}.png')))
print('Project:', ROOT)
print('Figures:', FIG)'''),
md('''## 1. Baseline feature comparison

A synthetic PCAP produced 10 matched unique directed tuples in the Mac and experimental Java outputs. The comparison covers 72 shared numeric feature names and excludes timestamps. It is a small diagnostic, not a measurement of model accuracy or proof that either extractor is correct.'''),
code('''parity_dir = ROOT / 'research/extractor_parity_sample'
baseline = json.loads((parity_dir / 'comparison.json').read_text())
candidate = json.loads((parity_dir / 'directional_sample_std_candidate_comparison.json').read_text())
display(pd.DataFrame([{'Comparison': 'Original Mac output', 'Shared features': baseline['shared_features_compared'],
                       'Features with at least one difference': baseline['features_with_differences'], 'Matched flows': baseline['matched_directed_tuples']},
                      {'Comparison': 'Research-only standard-deviation adjustment', 'Shared features': candidate['shared_features_compared'],
                       'Features with at least one difference': candidate['features_with_differences'], 'Matched flows': candidate['matched_directed_tuples']}]))
import sys
sys.path.insert(0, str(ROOT / 'research'))
from plot_feature_parity import make_figure
make_figure()
display(Image(filename=str(FIG / '01_baseline_feature_disagreement.png')))'''),
md(r'''## 2. A mathematically specified candidate

For directional packet lengths $x_1,\ldots,x_n$, population standard deviation is $\sigma=\sqrt{\sum_i(x_i-\bar x)^2/n}$; sample standard deviation is $s=\sqrt{\sum_i(x_i-\bar x)^2/(n-1)}$. For $n>1$, $s=\sigma\sqrt{n/(n-1)}$. A diagnostic applies this conversion to the forward and backward packet-length standard deviations.

This only checks the saved Java prototype's convention against the saved Mac output on one fixture. It is **not** a validated shared extractor, and the candidate has not been enabled in the desktop application.'''),
code('''directions = ['Fwd Packet Length Std', 'Bwd Packet Length Std']
comparison = pd.DataFrame([{'Feature': feature,
    'Differing flows before': baseline['different_flow_count_by_feature'].get(feature, 0),
    'Differing flows after diagnostic adjustment': candidate['different_flow_count_by_feature'].get(feature, 0)} for feature in directions])
display(comparison)
fig, ax = plt.subplots(figsize=(6.5, 4))
ax.bar(['Original', 'Diagnostic adjustment'], [baseline['features_with_differences'], candidate['features_with_differences']], color=['#b45b38', '#347aa4'])
ax.set_ylabel('Shared feature names with a difference')
ax.set_title('Feature differences on one synthetic fixture')
for i, value in enumerate([baseline['features_with_differences'], candidate['features_with_differences']]): ax.text(i, value+.2, str(value), ha='center')
ax.set_ylim(0, max(baseline['features_with_differences'], candidate['features_with_differences']) * 1.25)
fig.text(.01, .01, 'Diagnostic only; 10 matched flows, 72 shared features.', fontsize=8)
save_plot(fig, '02_directional_std_diagnostic')'''),
md('''## 3. Actual approved-capture flow feature profile

The following is an unsupervised data-quality audit of available TII prototype flow CSVs. It includes no inferred labels and is not a split-aware training analysis. Aggregate missingness or constant columns must **not** be used to select features before capture-separated splits are fixed. Non-finite counts, constant columns, ranges and missing values can reveal input quality issues; they do not prove that the values are correct.'''),
code('''profile_path = ROOT / 'research/TII_PROTOTYPE_FEATURE_AUDIT.json'
if not profile_path.exists():
    profile_path = ROOT / 'research/TII_SMALL_CAPTURE_FEATURE_AUDIT.json'
if not profile_path.exists():
    print('SKIPPED: no TII feature profile is available.')
else:
    print('Profile:', profile_path.name)
    profile = json.loads(profile_path.read_text())
    stats = profile['aggregate_features']
    feature_table = pd.DataFrame([{'Feature': name, **values} for name, values in stats.items()])
    print('Flows audited:', f"{profile['rows']:,}")
    print('Capture tables:', len(profile['captures']))
    print('Candidate features:', len(profile['candidate_feature_order']))
    print('No labels have been inferred and no transformation has been fitted.')
    display(feature_table.sort_values(['nonfinite', 'missing', 'malformed'], ascending=False).head(15))
    count_table = pd.DataFrame([{'Condition': 'Missing', 'Features affected': int((feature_table['missing'] > 0).sum())},
                                {'Condition': 'Non-finite', 'Features affected': int((feature_table['nonfinite'] > 0).sum())},
                                {'Condition': 'Malformed', 'Features affected': int((feature_table['malformed'] > 0).sum())},
                                {'Condition': 'Constant among finite values', 'Features affected': int(feature_table['constant_among_finite'].fillna(False).sum())}])
    display(count_table)
    fig, ax = plt.subplots(figsize=(8, 4)); ax.barh(count_table['Condition'], count_table['Features affected'], color='#347aa4')
    ax.invert_yaxis(); ax.set_xlabel('Number of candidate features'); ax.set_title('TII prototype feature quality indicators')
    fig.text(.01, .01, 'Descriptive only; captures are unsplit and the extractor is unvalidated.', fontsize=8)
    save_plot(fig, '03_tii_feature_quality')'''),
md('''## 4. Capture protocol coverage

The packet inventory below counts outer packet headers in the approved NetsLab web capture. It does not infer attack labels or establish flow-feature correctness. UDP packets that have structurally consistent GTP headers may contain inner traffic that requires separate processing. SCTP and fragmented traffic require explicit support.'''),
code('''coverage = json.loads((ROOT / 'research/NETSLAB_SLL_FEATURE_COVERAGE.json').read_text())
coverage_table = pd.DataFrame([{'Outer-packet category': k.replace('_', ' '), 'Packets': v} for k, v in coverage['mutually_exclusive_categories'].items()])
coverage_table['Percent of capture'] = 100 * coverage_table['Packets'] / coverage['packet_records']
print('Packet records:', f"{coverage['packet_records']:,}")
print('UDP GTP-port candidates:', f"{coverage['overlapping_details']['udp_gtp_port_candidate']:,}", '(overlaps UDP; tunnel decoding not verified)')
display(coverage_table)
fig, ax = plt.subplots(figsize=(9, 4))
ax.barh(coverage_table['Outer-packet category'], coverage_table['Packets'], color='#6885a1')
ax.invert_yaxis(); ax.set_xlabel('Packet records'); ax.set_title('NetsLab XSS capture: observed outer-header categories')
fig.text(.01, .01, 'Protocol inventory only; no flow labels or extraction correctness established.', fontsize=8)
save_plot(fig, '04_netslab_packet_coverage')'''),
md(r'''## 5. Leakage-safe preprocessing for the future model

After the capture-level split and feature schema are frozen, fit a median imputer and standard scaler **only on the training partition**. For feature $j$, the imputed value is the training median when missing; the standardized value is $z_j=(x_j-\mu_{j,train})/\sigma_{j,train}$. Use the same frozen training statistics on validation and test data. An entirely missing training column must cause a review, not silent zero filling.

The current data has not met the requirements for that step. Consequently this notebook deliberately does not fit preprocessing on the unsplit diagnostic captures or generate model scores.'''),
code('''study_manifest = ROOT / 'research/study_manifest.json'
if not study_manifest.exists():
    print('NOT FITTED: reviewed five-class split manifest is missing.')
else:
    print('A manifest exists. Review dataset labels, extractor identity, capture overlap, and readiness before running the separate training pipeline.')
print('Training-fitted preprocessing lives in backend/research/nine_class_experiment.py; running it requires reviewed inputs.')'''),
md('''## Interpretation and next checks

Validate packet-to-flow boundaries, units and protocol coverage on independent fixtures and representative captures; resolve remaining feature differences; verify source labels and class coverage; freeze a common extractor and schema; only then fit preprocessing and train/evaluate the five-model study. Model explanations, accuracy and claims of improvement are not generated here.''')]
notebook = nbformat.v4.new_notebook(cells=cells, metadata={'kernelspec': {'display_name': 'Python 3', 'language': 'python', 'name': 'python3'}, 'language_info': {'name': 'python', 'version': '3'}})
shell = InteractiveShell.instance()
counter = 0
for cell in notebook.cells:
    if cell.cell_type != 'code':
        continue
    counter += 1
    with capture_output(stdout=True, stderr=True, display=True) as captured:
        result = shell.run_cell(cell.source, store_history=False)
    if result.error_before_exec or result.error_in_exec:
        raise RuntimeError(f'Cell {counter} failed: {result.error_before_exec or result.error_in_exec}\n{captured.stderr}')
    outputs = []
    for item in captured.outputs:
        outputs.append(nbformat.v4.new_output('display_data', data=item.data, metadata=item.metadata))
    if captured.stdout:
        outputs.append(nbformat.v4.new_output('stream', name='stdout', text=captured.stdout))
    if captured.stderr:
        outputs.append(nbformat.v4.new_output('stream', name='stderr', text=captured.stderr))
    cell.outputs = outputs
    cell.execution_count = counter
nbformat.validate(notebook)
path = root / 'research/FEATURE_ENGINEERING.ipynb'
nbformat.write(notebook, path)
print(f'Wrote {path} with {counter} executed code cells')
