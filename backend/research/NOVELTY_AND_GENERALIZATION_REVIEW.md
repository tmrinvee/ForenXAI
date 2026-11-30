# Novelty and generalization review

## Literature comparison (19 November 2026)

This is a targeted search, not a systematic review or proof of originality. The contribution should not be described as the first invariant or domain-generalizing forest.

| Prior work | Relevant idea | Relationship to this prototype |
|---|---|---|
| [Invariant Random Forest (2024)](https://ojs.aaai.org/index.php/AAAI/article/view/29283) | Penalizes changes in split behavior across environments during tree growth. | The prototype scores pooled Gini gain, rewards the minimum signed class separation across supported captures, and penalizes variation in within-capture gains and support gaps. This is a different stated formula, but both alter splits using environments; similarity is substantial. Our `IRFReference` is an approximation, not validated author code. |
| [Constrained Random Forest (2026)](https://proceedings.mlr.press/v337/lingjaerde26a.html) | A domain-constrained framework applied to forests to favor stable predictive mechanisms. | Shares the objective of stable prediction across domains. The present prototype uses a local capture-level split heuristic, rather than establishing equivalence to the published framework. A full technical comparison and author-implementation benchmark remain outstanding. |
| [Domain Adaptive Bootstrap Aggregating (2025)](https://doi.org/10.1109/TSP.2025.3608642) | Adapts bootstrap sampling to a target distribution using target data. | The prototype balances source capture/class buckets without target data. Both modify ensemble sampling, but target adaptation and source-only balancing are different settings. |

The defensible claim is a proposed combination and a forensic-domain evaluation, not an established new class of random forests or proven superiority. The specific formula and use case must be checked against additional work and discussed with the panel. The empirical results below do not support a claim that the new split score improves generalization.

## Matched development comparison

`compare_robust_baselines.py` ran the same five leave-one-capture-out folds and stratified subset for an ordinary scikit-learn forest, approximate IRF, balanced-bootstrap forest, and the combined balanced/capture-margin method. All use eight trees and seed 42. Standard RF uses scikit-learn's candidate splits and bootstrap; the IRF approximation considers all features and uses a penalty selected after prior results. Accordingly, differences cannot be attributed solely to the split rule. The same out-of-fold labels select each threshold and report its results, under a per-capture empirical 5% benign false-positive constraint. The comparison is post-hoc and optimistic, and observed pooled FPR does not guarantee future FPR.

| Model | Attack recall | Pooled false-positive rate |
|---|---:|---:|
| Standard Random Forest | 30.60% | 1.52% |
| Approximate IRF | 20.48% | 1.60% |
| Balanced bootstrap only | 25.01% | 1.28% |
| Balanced + capture-margin score | 20.78% | 1.16% |

`runs/shared_baseline_diagnostic/results.json` includes the source-label breakdown and hashes. In the balanced-only model, the held-out sample contained 500 GoldenEye, 500 HOIC and 500 LOIC-UDP labeled flows; none were flagged at the selected threshold. It flagged 500/500 FTP-BruteForce and 452/500 SlowHTTPTest rows. These labels occur in particular capture days in this subset, so attack type and capture are confounded. This demonstrates uneven coverage, not its cause; label quality, feature semantics, and data provenance need independent investigation.

`compare_fusion_diagnostic.py` also tested a benign Isolation Forest rank combined with the balanced forest, fitted only on the source captures for each fold. In the post-hoc sweep, weights 0, .25, .5, .75 and 1 for the supervised score gave 13.45%, 2.96%, 17.50%, 23.52% and 25.01% attack recall respectively; the last is the supervised score alone. All had zero worst-capture/class recall. Thus this anomaly fusion did not solve the missed-capture problem under this threshold procedure. See `runs/fusion_capture_diagnostic/results.json`. Mixtures and thresholds use the same OOF labels, and anomaly ranks are not probabilities.

## Work required before a generalization claim

1. Obtain new independently sourced captures with documented collection, labeling and feature extraction; ensure common units and direction conventions and audit packet/flow provenance. Previously inspected HIKARI and TII data are development diagnostics, not untouched final tests.
2. Freeze preprocessing, model variants, baseline implementations, metrics, threshold selection, and the evaluation code before accessing final labels. Use official author code where feasible; record departures and match budgets.
3. Use nested capture-level training and threshold selection, reserve separate environments for final evaluation, and include multiple environments containing each attack family where possible. Report per-capture and per-attack recall, false positives, uncertainty and operational review load, rather than accuracy alone.
4. Evaluate benefit to investigators with actual participants and prespecified outcomes. A model result alone does not establish investigator benefit.

These steps require suitable new data and, for investigator benefit, participants; neither outcome can be created by modifying a model or reusing previously examined test labels.
