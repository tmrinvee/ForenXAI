# Maximin capture-separation forest: algorithm and proof

This document defines a proposed research algorithm and proves an **empirical split-level property**. It does not prove that the algorithm is globally novel, improves classification, or generalizes to an unseen network. The property is a direct minimax identity, not a claim of a new theorem in statistics.

## Algorithm

For a binary-labeled training set with capture IDs, draw each tree's bootstrap equally across classes and, within each class, approximately equally across capture groups. Grow a tree as follows. At a node consider a random subset of features and a finite set of quantile cuts, subject to the minimum child-size rule. A group is supported if at least `min_class` **distinct original rows** from each class reach the node. Stop if any training group is unsupported. For every candidate split, let `L` mean the observation goes to its left branch and calculate, for each group g,

    d_g = P_hat(L | Y=1, g, node) - P_hat(L | Y=0, g, node).

These empirical rates count occurrences in that tree's bootstrap, including repeated rows. Define

    J = max( min_g d_g, min_g (-d_g) ).

The two terms represent choosing left or right as the attack-associated side. Select the candidate with largest strictly positive J; use pooled Gini gain only to break equal-J ties. Stop if none is positive. The children recurse with the same rules; leaf scores are bootstrap attack fractions and tree scores are averaged. Class-balanced sampling means these scores should not be interpreted as calibrated probabilities.

## Theorem: node-level mixture separation

Fix a trained tree, one of its selected nodes, its candidate split, and the finite set of supported training groups. Let h=+1 if the first term of J is chosen and h=-1 otherwise. For any shared weight vector w in the probability simplex, form separate empirical class-conditional branch rates by applying **the same** w to the attack and benign group rates. Then the signed difference in the resulting two rates is at least J. Moreover J is the largest such worst-case lower bound attainable by choosing h from {+1,-1} for this split.

### Proof

For any fixed orientation h and simplex weights w, linearity gives

    h [ sum_g w_g P_hat(L | Y=1,g,node)
      - sum_g w_g P_hat(L | Y=0,g,node) ]
      = sum_g w_g (h d_g)
      >= min_g (h d_g),

because w is nonnegative and sums to one. Equality is attained by placing all weight on a group achieving that minimum. Thus the worst-case separation for orientation h is exactly `min_g(h d_g)`. Maximizing over the two orientations gives `max(min_g d_g, min_g -d_g) = J`. The search chooses the largest positive J among the **finite candidates actually evaluated** at the node, with Gini as an exact tie-breaker. This establishes the stated guarantee. QED.

## Assumptions and limits

- The result applies to the same weights for attack and benign conditional distributions. If class-specific group mixtures use different weights, the bound need not hold. The equality of mixture weights does not follow from the dataset.
- The empirical distributions are the bootstrapped node samples, not the original dataset or population. The proof holds for these observed numbers even though the samples and split were selected adaptively; it supplies no confidence interval and no out-of-sample guarantee.
- Each selected node has support for all groups present in that tree's training data. Nodes lacking support stop, possibly producing shallow or constant trees. Support counts distinct rows, while rate calculations use bootstrap occurrences.
- This is a branch-separation bound, not a bound on the accuracy, recall, FPR, calibration, individual leaf or ensemble predictions. It does not guarantee unseen attacks will be found, and no actual future distribution need be a mixture of the training groups.
- Similar environment-invariant trees and forests exist, including [Invariant Random Forest](https://ojs.aaai.org/index.php/AAAI/article/view/29283) and [Constrained Random Forest](https://proceedings.mlr.press/v337/lingjaerde26a.html). A literature search and formal mathematical proof cannot establish worldwide novelty; a comprehensive comparison is still required.

## Reproduction

Run `python -m research.evaluate_minimax_separation` from `backend` once to create the development report. The script refuses to overwrite existing results. Its leave-one-capture-out scores reuse development data and select the threshold on the same out-of-fold labels used for reporting. See `runs/minimax_separation_development/results.json` and the shared baseline comparison for results. This is not an independent final evaluation.

On the 7,066-flow class-stratified development subset, using eight trees and one seed, the selected threshold flagged zero of 4,566 attack-labeled flows and zero of 2,500 benign-labeled flows. Attack recall and pooled false-positive rate were both 0%; macro-F1 was 0.2613. At the same development procedure, the earlier standard RF baseline had attack recall 30.60% and pooled false-positive rate 1.52%. The new model produced 13–21 splits across eight trees per fold. The strict support requirement may limit tree growth, but this run does not identify the cause of the failure. Threshold selection and the observed negative result do not establish performance at other thresholds or on other sources. This prototype should not be used as an operational detector.

## Follow-up: hybrid split criterion

`hybrid_separation_forest.py` tests a less restrictive tree. At each node it identifies capture groups having `min_class` distinct original rows per class. For a candidate split, with at least two supported groups, it chooses the score

    pooled_Gini_gain + 0.1 * max(0, J_supported).

If fewer than two groups are supported, it uses pooled Gini gain. It does not require every training group at every node, and it chooses the candidate with maximum **combined score**, not necessarily maximum J. The previous mixture theorem applies to `J_supported` only for that split's supported bootstrap groups and same-class mixture weights; no guarantee follows for excluded groups, zero-reward fallback nodes, the complete tree or unseen traffic. Selecting a split with a positive reward retains the local positive separation property, not a proof that it improves prediction. The function chooses one of finitely many random-feature quantile candidates; the method remains stochastic and uncalibrated.

To remove the previous threshold-selection leak into the reported capture, `nested_capture_comparison.py` computes inner held-out-capture scores using only the outer training captures, selects a threshold on those scores, then evaluates the outer capture. This is still post-hoc development: the dataset and method family were already inspected, and the five capture days are not independently collected environments. Sample FPR constraints cannot guarantee future FPR. The same code also compares standard and balanced-only forests under the same nested capture protocol; the original approximate IRF is not included in this nested run.

The related-work search also identified [Time Robust Forest](https://teses.usp.br/teses/disponiveis/45/45134/tde-16112021-193305/pt-br.html), which considers changes over time when growing trees, and [Era Splitting](https://arxiv.org/abs/2309.14496), which develops environment-aware tree split criteria. These are material prior work, not a proof of equivalence; this review does not establish novelty. A complete reproducible comparison, including author code where feasible, remains necessary.

### Nested capture results

Using the same 7,066 stratified development rows, eight trees and seed 42, the outer-fold results were:

| Model | Attack recall | Pooled FPR | Macro-F1 | Worst capture/class recall |
|---|---:|---:|---:|---:|
| Standard Random Forest | 30.51% | 1.32% | 0.5355 | 0.40% |
| Balanced sampling, pooled Gini | 19.62% | 0.56% | 0.4508 | 0% |
| Hybrid separation forest | 11.21% | 0.12% | 0.3766 | 0% |

The hybrid missed all attack-labeled rows in three outer captures. It grew 152–190 splits per eight-tree outer model, compared with 13–21 splits for the earlier strict maximin run. Different scores, thresholds and split rules prevent attributing the recall difference to tree depth alone. All threshold and per-capture results appear in `runs/nested_hybrid_development/results.json`. The standard model's observed FPR and recall describe this class-stratified development sample, not expected deployment performance. The hybrid algorithm does not demonstrate an improvement under this evaluation and should not replace the application model.
