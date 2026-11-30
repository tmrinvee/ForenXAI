---
title: "FORENXAI: Five-Class Experiments and Adaptive XGBoost"
subtitle: "Detailed research and implementation record"
date: ""
geometry: margin=22mm
fontsize: 10pt
header-includes:
  - \usepackage{float}
  - \usepackage{booktabs}
  - \usepackage{longtable}
  - \usepackage{amsmath}
---

# 1. Purpose and scope

This report reconstructs the recorded five-class network-traffic experiments and explains the mathematical adjustment used by the adaptive XGBoost artifact installed in FORENXAI. It distinguishes the original five-model screening, later ordinary XGBoost comparator, and adaptive search; these are separate experiments and their training configurations must not be conflated.

**Interpretation boundary:** the numerical results are agreement with candidate labels under the recorded within-capture split. Labels were not independently verified, the prototype extractor has known defects, and training and evaluation share captures. The test split had been inspected before later development. These results are exploratory; they do not establish independent accuracy, real-world false-positive rates, general superiority, or algorithmic novelty.

The model predicts **Benign, DoS, DDoS, Brute Force, and Reconnaissance**. It does not predict a separate Web Attack class. The data examined for these experiments came from the locally available TII-SSRC-23 candidate subset; the results should not be described as training or testing on all datasets planned for the project.

# 2. Data preparation and features

The recorded input builder started with 145,516 candidate rows and excluded 1,450 rows in exact-feature groups with conflicting candidate labels and 4,661 same-label duplicates. It retained 139,405 candidate flows: 339 Benign, 77,355 DoS, 17,653 DDoS, 33,716 Brute Force, and 10,342 Reconnaissance. Publisher-associated labels remain candidate associations rather than independently verified packet-to-flow ground truth.

The five-model screening sampled at most 4,000 rows per class, resulting in 16,339 rows: 339 Benign and 4,000 for each attack class. These are deliberately sampled proportions and are not estimates of natural attack prevalence. Candidate rows were partitioned by class and exact feature-vector group. A training-only median imputer and standard scaler were fitted and then applied to validation and test data. The prediction input has 76 numeric features in a fixed order, including duration, directional packet and byte counts, rates, packet lengths, inter-arrival times, flags, windows, and active/idle statistics. Identifiers such as IPs, ports, timestamps, Flow ID and label are excluded from that model feature order. Extractor equivalence and label semantics are not yet validated.

| Split | Total rows | Benign | Each attack class |
|:--|--:|--:|--:|
| Training | 9,803 | 203 | 2,400 |
| Validation | 3,268 | 68 | 800 |
| Test | 3,268 | 68 | 800 |

The exact-vector grouping prevents identical feature vectors from being assigned across splits, but it does not prevent similar flows or the same capture environment from crossing splits. Ten capture IDs appear in all three partitions; all 3,268 test rows come from captures also represented in training. The available recorded subset has only one DoS capture and one Reconnaissance capture. Therefore this is **not capture-independent validation**.

# 3. Five-model screening

The screening trained Random Forest, XGBoost, a multilayer perceptron (MLP), a one-dimensional convolutional neural network (CNN-1D), and a long short-term memory network (LSTM). The recorded Random Forest and XGBoost baseline used 32 trees; the neural networks used four epochs. This is a lightweight, unequal-capacity screening rather than a thorough comparison with equal tuning budgets.

Models were ordered using five-class validation macro-F1. The table reports actual recorded percentages and test agreement for context; later development repeatedly inspected the same test data.

| Baseline | Validation accuracy | Validation macro-F1 | Test accuracy | Test macro-F1 |
|:--|--:|--:|--:|--:|
| XGBoost | 99.27% | 98.84% | 99.39% | 98.65% |
| Random Forest | 99.27% | 98.32% | 99.36% | 98.63% |
| MLP | 83.54% | 84.88% | 82.74% | 84.55% |
| CNN-1D | 22.28% | 12.25% | 23.38% | 13.12% |
| LSTM | 24.48% | 7.87% | 24.48% | 7.87% |

![Recorded five-model validation screening; exploratory candidate-label agreement.](baselines.png){width=95%}

XGBoost ranked first by validation macro-F1, followed by Random Forest. Two weighting variants of XGBoost achieved 97.23% and 97.16% validation macro-F1; two Random Forest variants achieved 97.29% and 96.66%. They fell below the first XGBoost baseline on that selection metric. Some variants reduced the benign false-positive count, so they were not worse on every metric. The original XGBoost was selected in this screening; the later adaptive work is a separate phase.

# 4. Later ordinary XGBoost comparison

For the later adaptive comparison, **ordinary XGBoost** means the separately trained standard-objective model used as the direct comparator in the adaptive study. It used 160 boosting rounds, maximum depth 5 and learning rate 0.06, with 46,145 training rows and the earlier fitted 76-feature preprocessing. The earlier 32-tree screening XGBoost used 9,803 training rows. The later comparator retained those rows and added 36,342 candidate training flows from the same source captures, excluding validation/test row identities and exact feature hashes. The change from the initial screening model therefore combines more training data and different tree settings; it cannot isolate a single cause of improvement.

The adaptive and ordinary models in the direct comparison used the same later training rows, frozen preprocessing and stated tree settings. Six adaptive candidates were evaluated on the already-inspected validation split. The rule required strictly higher validation accuracy and macro-F1 than ordinary XGBoost, no increase in benign false positives, and no increase in attack rows predicted benign. Among eligible candidates the highest validation macro-F1 was chosen. The test had been used in earlier investigations, so the following test figures are diagnostic rather than a locked independent final evaluation.

# 5. Adaptive objective: mathematical formulation

For a flow $i$ with target class $y_i$ and predicted class margins $z_{ik}$, define

$$p_{ik}=\frac{e^{z_{ik}}}{\sum_{j=1}^{5}e^{z_{ij}}},\qquad \ell_i=-\log p_{i,y_i}.$$

A group $g$ is the pair **(capture/session identifier, candidate class)**. If $n_g$ is its row count, its mean loss is $L_g=n_g^{-1}\sum_{i\in g}\ell_i$. Let $\pi_g$ be the prior group mass. The implementation assigns class masses in proportion to $(b,1,1,1,1)$, where $b$ is the benign-prior parameter, then divides each class mass equally among its observed capture-class groups. These priors sum to one.

The smooth adaptive group risk and group weights are

$$R= n\tau\log\!\left(\sum_g\pi_g e^{L_g/\tau}\right),\qquad q_g=\frac{\pi_g e^{L_g/\tau}}{\sum_h\pi_h e^{L_h/\tau}}.$$

Here $\tau>0$ controls how sharply higher-loss groups are emphasized. The actual training objective combines ordinary cross-entropy and group risk with adaptive fraction $\alpha$:

$$J=(1-\alpha)\sum_i\ell_i+\alpha R.$$

Differentiating $R$ gives $\partial R/\partial L_g=nq_g$ and $\partial L_g/\partial\ell_i=1/n_g$ for $i\in g$. Thus each row's effective multiplier and the class-margin gradient are

$$w_i=(1-\alpha)+\alpha\frac{nq_{g(i)}}{n_{g(i)}},\qquad
\frac{\partial J}{\partial z_{ik}}=w_i\left(p_{ik}-\mathbf{1}[y_i=k]\right).$$

The implementation recomputes these weights from current model margins during training. They average one, keeping the overall gradient scale comparable to ordinary summed loss. The custom curvature supplied to XGBoost is the positive diagonal upper-bound surrogate

$$h_{ik}=w_i\max\{2p_{ik}(1-p_{ik}),10^{-12}\}.$$

This curvature treats group weights as fixed for the round. It is **not** the full Hessian of the coupled adaptive objective and does not make training an exact Newton step for $J$. XGBoost's normal tree-building and regularization operate on the supplied gradients and surrogate curvatures; the study does not implement a new tree structure or inference rule. At inference, the result remains a standard five-output boosted-tree model with softmax probabilities.

The selected configuration was $\tau=3$, $b=1$, and $\alpha=0.05$: 95% ordinary cross-entropy and 5% adaptive group risk. The method is intended to pay additional attention to high-loss capture-class groups, but high loss may also reflect label or extraction errors. It does not guarantee lower false positives, calibrated scores, or better performance on new captures.

# 6. Adaptive selection and recorded results

| Benign prior $b$ | Adaptive fraction $\alpha$ | Validation accuracy | Validation macro-F1 | Benign FP / 68 | Eligible? |
|--:|--:|--:|--:|--:|:--|
| 0.10 | 0.05 | 99.7552% | 99.2441% | 4 | No |
| 0.10 | 0.15 | 99.7552% | 99.2441% | 4 | No |
| 0.25 | 0.05 | 99.7858% | 99.4115% | 3 | No |
| 0.25 | 0.15 | 99.7858% | 99.4115% | 3 | No |
| 1.00 | 0.05 | 99.8164% | 99.5766% | 2 | Yes |
| 1.00 | 0.15 | 99.7552% | 99.2618% | 2 | No |

All six used $\tau=3$. Recorded candidate training times were approximately 9.32–9.90 seconds under the recorded environment, but a matched baseline time and full end-to-end application benchmark are not available in this comparison. These values should not be used as a reliable overhead claim.

| Measure | Ordinary validation | Adaptive validation | Ordinary test | Adaptive test |
|:--|--:|--:|--:|--:|
| Accuracy | 99.7858% | 99.8164% | 99.7552% | 99.7858% |
| Macro precision | 99.8260% | 99.8511% | 99.8011% | 99.8261% |
| Macro recall | 99.0176% | 99.3118% | 98.1853% | 98.4794% |
| Macro-F1 | 99.4115% | 99.5766% | 98.9522% | 99.1244% |
| Benign false-positive rate | 4.41% (3/68) | 2.94% (2/68) | 8.82% (6/68) | 7.35% (5/68) |
| Attacks predicted benign | 0/3,200 | 0/3,200 | 0/3,200 | 0/3,200 |

![Ordinary and selected adaptive XGBoost on the recorded splits; exploratory only.](adaptive_comparison.png){width=98%}

The test difference in benign false positives is **one flow** (6 versus 5 out of 68). One benign error represents approximately 1.47 percentage points. The validation accuracy difference is also one flow out of 3,268. The measured differences are small relative to the limitations of the sampled, shared-capture evaluation; no significance or generalization conclusion follows.

## 6.1 Diagnostic test performance by candidate class

| Class | Support | Ordinary precision | Ordinary recall | Ordinary F1 | Adaptive precision | Adaptive recall | Adaptive F1 |
|:--|--:|--:|--:|--:|--:|--:|--:|
| Benign | 68 | 100.00% | 91.18% | 95.38% | 100.00% | 92.65% | 96.18% |
| DoS | 800 | 99.26% | 100.00% | 99.63% | 99.26% | 100.00% | 99.63% |
| DDoS | 800 | 99.88% | 100.00% | 99.94% | 99.88% | 100.00% | 99.94% |
| Brute Force | 800 | 99.87% | 99.75% | 99.81% | 100.00% | 99.75% | 99.87% |
| Reconnaissance | 800 | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% |

Here precision, recall and F1 are per-class measures against candidate labels, not evidence that individual events are confirmed attacks. Macro metrics average each of the five class metrics equally. Benign FPR is the number of candidate Benign rows predicted as any attack divided by the number of candidate Benign rows.

# 7. Explainability and application integration

The selected adaptive artifact is installed in both desktop packages with the same saved preprocessing and model feature order. TreeSHAP explains the chosen class's **raw margin**, not a probability change or causal effect. A recorded compatibility check on 32 previously inspected validation flows reported SHAP shape $32\times76\times5$, a maximum margin additivity error of approximately $3.81\times10^{-6}$, and maximum probability difference of approximately $2.38\times10^{-7}$. This is an implementation consistency check, not an accuracy or forensic-validity evaluation.

The application aggregates class predictions into a case summary and provides detailed flows, candidate packet links, priority, optional Suricata information and recommendations in its case workflow and exports. Packet-to-flow links are candidates based on available tuple matching, not independently verified evidence associations. Model predictions do not themselves establish malicious activity. Mac and Windows extraction paths and end-to-end outputs require independent parity and operational evaluation.

# 8. What the evidence supports and remaining work

The recorded result supports the narrow statement that **the selected adaptive candidate scored better than the ordinary comparator on these particular exploratory validation and previously inspected test rows**. It does not support a claim of general superiority, independently verified detection performance, or established methodological novelty. A literature review is required to determine how this group-risk formulation relates to prior distributionally robust or group-weighted boosting work.

For a defensible evaluation, obtain independently documented captures with verified labels and enough groups per class; validate feature units, direction and preprocessing across operating systems; separate captures or sessions across training, validation and final test; fit preprocessing only on training data; freeze the candidate and selection protocol before an untouched test; compare standard XGBoost, static weighting and group balancing under comparable tuning budgets; and report per-class and per-capture outcomes, false-positive counts and intervals, calibration, resource use and end-to-end timing. Conduct external testing only on classes with compatible verified labels and report unsupported classes explicitly.

# 9. Reproduction and source records

The detailed records are in the project handover. The most relevant are:

- `research/exploratory_five_class/model_results/comparison.csv`, `metrics.json`, `capture_overlap_audit.json`, and `selection_before_test.json` — initial five-model screening and split audit.
- `research/exploratory_five_class/xgb_expanded/README.md` and `metrics.json` — provenance of the later ordinary XGBoost comparator; the directory name is historical.
- `research/exploratory_five_class/adaptive_vs_expanded/selection_before_test.json`, `test_diagnostic.json`, and `shap_check.json` — six trials, selected settings, diagnostic test and SHAP check; the directory name is historical.
- `backend/research/adaptive_five_class_xgboost.py` and `backend/tests/test_adaptive_five_class_xgboost.py` — objective implementation and mathematical consistency tests.
- `research/EXPLORATORY_FIVE_MODEL_COMPARISON.ipynb` — initial exploratory five-model notebook. It is not by itself the later adaptive comparison.

The report's two figures and tables are descriptive records of the existing experiments, not independent new measurements.
