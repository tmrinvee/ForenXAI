# Novelty assessment: current experimental detector

Assessment date: 19 November 2026. This is a targeted literature search, not a systematic review, patent search, or proof that any technique is new. Claims below are limited to what was inspected. Some publications were available only as indexed abstracts; do not infer their full methods from an abstract.

## Our exact prototype

The research detector combines (1) XGBoost with a capture/binary-class grouped log-sum-exp logistic loss, using per-round softmax group weights and a diagonal Hessian approximation, and (2) an Isolation Forest fit on training-benign rows, scored by rank against its in-sample benign reference. It flags the union of independently thresholded branch scores. The examined threshold allocation and branch combination were selected after inspecting development results. The prototype is binary, not the application's multiclass model; it does not establish investigator benefit or verified packet-to-flow linkage.

## Closest work found

| Work | What the source establishes | Relationship and verification still needed |
|---|---|---|
| [Intelligent Network Intrusion Detection Using ML With Hybrid XGBoost and Anomaly Fusion](https://doi.org/10.1109/ISCS69371.2025.11386234), ISCS 2025, indexed IEEE abstract | Describes supervised XGBoost fused with a benign-only anomaly ensemble including Isolation Forest and PCA, using a weighted score. | Very close to our two-branch motivation and the weighted fusion we previously tested. Our reported union thresholds and group-loss objective differ from the abstract's description, but the full paper was not accessible in this search. Review the full paper and code before asserting a distinction; the abstract does not establish whether it considers an OR rule, group loss, or the same data protocol elsewhere. |
| [Finding Optimally Robust Data Mixtures via Concave Maximization](https://arxiv.org/abs/2406.01477), 2024 | Studies group-robust weighting and applies its MixMax method to XGBoost. | Group robustness with XGBoost is not new. Our per-round smooth capture/class-group loss and diagonal curvature approximation are a different stated implementation; no benchmark or exhaustive formula-level comparison has been completed. |
| [Invariant Random Forest](https://doi.org/10.1609/aaai.v38i12.29283), AAAI 2024 | Penalizes environment-unstable tree splits and constructs a forest. | Close to our earlier capture-aware forest; neither adding an environment penalty nor a modified split is enough for a broad novelty claim. Our IRF comparator is an unvalidated approximation rather than the authors' code. |
| [Era Splitting](https://arxiv.org/abs/2309.14496), 2023 preprint / 2026 publication | Designs environment-aware split criteria for tree boosting. | Similar motivation and changes inside tree growth. Review its full criteria against our earlier forest; no claim of equivalence or distinct novelty is justified from this brief review. |
| [Conformal prediction for network intrusion triage and analysis of unseen attack families](https://link.springer.com/article/10.1007/s44564-026-00033-y), 2026 | Studies uncertainty-aware intrusion triage and unseen attack families. | Unfamiliar-attack triage itself is established; our in-sample anomaly ranks are not conformal probabilities or coverage guarantees. |
| [TRACE: Feature-Space Feasible Action Contracts for Explainable Intrusion Triage](https://www.mdpi.com/2079-9292/15/15/3291), 2026 | Presents uncertainty-aware triage with an explicit audit/deferral layer. | Auditable detection-to-triage workflows are established. It is not an exact reproduction of our packet-candidate selector; compare detailed objectives and evidence assumptions before claiming a forensic contribution. |

## Claims the evidence supports now

1. We implemented an experimental objective that changes XGBoost's boosting gradients using observed capture/class losses, plus a separate benign-anomaly branch. This is a **description of implementation**, not a novelty claim.
2. In one post-hoc nested development comparison, the 10%+5% inner-cap union had 54.34% pooled attack recall and 1.96% pooled FPR, compared with 40.12% and 6.52% for group-loss XGBoost alone under a 15% inner cap. Method and cap allocation were chosen after examining these development captures; independently selected thresholds, small numbers of captures, attack/capture confounding, and altered class prevalence limit interpretation. It flagged 487/500 LOIC-UDP and 0/500 HOIC rows in the previously missed capture. See `MISSED_CAPTURE_FOLLOWUP.md`.
3. A potential **application-level research question**, not an established finding, is whether this specific group-loss and two-branch protocol provides a useful accuracy/workload trade-off across independent network environments compared with published and simpler alternatives.

## What is not established

- Novelty of the exact formula or combination, priority against all prior research, or a new mathematical theorem.
- Superiority at equal externally meaningful false-positive and review budgets; the current inner 15% constraint is not an outer or population FPR guarantee.
- Reliable detection of unseen attacks, including HOIC in this development fold, external generalization, multiclass performance, correct packet-to-flow attribution, and investigator benefit.
- That a supervisor will accept an application/evaluation contribution if an original detection algorithm is mandatory.

## Minimum evidence before a defensible novelty claim

1. Obtain and read the full ISCS 2025 XGBoost/anomaly paper and other closest sources; record exact objectives, branch decisions, grouping, feature extraction, validation protocol, and any available code. Search forward/backward citations and retain queries, dates, and exclusions. Escalate a close match to the adviser rather than rebrand it.
2. Specify a genuinely distinguishable **technical mechanism** and its assumptions before using final evaluation labels. An unexplored formula is a hypothesis, not established novelty; a theorem must prove a nontrivial property of the actual algorithm and its assumptions, not generalize an in-sample algebraic identity to future traffic.
3. Implement published methods or their authors' code where feasible and clearly label approximations. Compare: ordinary XGBoost, group-balanced objective, adaptive group objective, benign anomaly, published supervised/anomaly fusion, simple OR, and the full candidate. Match data, search budgets, capacity, preprocessing, thresholds and compute; ablate each proposed component.
4. Freeze preprocessing, labels, group definitions, selection, FPR/workload operating region, hyperparameters, code and hashes before evaluating new independent captures. Include multiple independent captures per attack family, verify feature extraction and packet/flow provenance, report per-family/per-capture recall and FPR, confidence intervals at the capture level, and workload. TII and HIKARI have already been examined and cannot be final untouched tests.
5. For a digital-forensic benefit claim, evaluate actual investigator tasks with independent packet-to-flow ground truth and participants under a prespecified protocol. Do not infer benefit from classification metrics or synthetic fixtures.

If this work cannot demonstrate a credible distinction and practical benefit, change the thesis claim or pursue a different technical contribution; more post-hoc tuning cannot establish novelty.
