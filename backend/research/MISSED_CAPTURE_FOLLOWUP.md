# Follow-up: attack-labeled flows missed in the held-out capture

## Problem and what was changed

In the earlier five-day CSE development sample, the Wednesday-21 outer fold contained 500 `DDOS attack-HOIC` and 500 `DDOS attack-LOIC-UDP` flows; the ordinary and group-loss XGBoost detectors flagged zero at their selected thresholds. Neither attack label occurs in the other four training capture days for that fold. This is an observed support gap and a plausible difficulty, not proof that label absence caused the failure. The source labels and common feature semantics have not been independently verified.

The new experimental detector keeps the group-loss XGBoost branch and adds an Isolation Forest fitted on the training fold's benign rows. It computes an in-sample benign anomaly rank, then flags a row if either the supervised score or anomaly rank exceeds its independently selected threshold. The rank is not a calibrated probability, and a flag is a review prompt, not proof of an attack. The code is `xgb_anomaly_detector.py` and `xgb_anomaly_union.py`. Neither retrains or replaces the desktop application's multiclass classifier.

## Exploratory findings

All results below use the same previously inspected 7,066-row, class-stratified CSE subset, one seed, and five leave-one-capture-out outer folds. Each outer capture is excluded from training and its thresholds are chosen using inner capture-held-out predictions. The anomaly branch and the tested settings were selected **after** examining earlier development results. Accordingly, the results are exploratory and not an independent test. The source attack labels are confounded with capture day. Pooled rates and class proportions here should not be interpreted as deployment prevalence.

In an initial score-fusion diagnostic, the anomaly-only model, at its 5% per-inner-capture FPR cap, flagged 487 of 500 LOIC-UDP rows but zero HOIC rows in the original missed capture. Its median anomaly rank was approximately 0.982 for LOIC-UDP and 0.391 for HOIC. The XGBoost branch's median score was approximately 0.554 for HOIC, below its outer-fold decision threshold 0.885. These describe the sampled rows and chosen scores; they do not establish the cause of failure. Weighted-average score fusions still missed the whole capture. See `runs/xgb_anomaly_nested_diagnostic/results.json`.

We then tested a union rule. With a post-hoc inner threshold allocation of **10% supervised plus 5% anomaly**, the original missed capture had:

| Label | Flagged | Total |
|---|---:|---:|
| HOIC | 0 | 500 |
| LOIC-UDP | 487 | 500 |
| Benign | 1 | 500 |

Across all five held-out captures, this union flagged 2,481 of 4,566 attack-labeled rows (54.34% recall), and 49 of 2,500 benign-labeled rows (1.96% pooled FPR). The outer FPR was 5.2% in Friday-23, illustrating why the original 5% operating goal cannot be claimed for every capture. Results and model are in `runs/xgb_anomaly_union_10_5_posthoc/`. This setting has a **15% maximum inner empirical FPR bound**, not the original 5% cap, and was chosen after looking at development results.

For a fairer exploratory comparison on the same folds, the two single-branch baselines were given the same **15% per-inner-capture cap**, although their operating points and thresholds differ:

| Method | Attack recall | Pooled FPR | Macro-F1 | HOIC in original missed capture | LOIC-UDP in original missed capture |
|---|---:|---:|---:|---:|---:|
| Group-loss XGBoost alone | 40.12% | 6.52% | 0.5879 | 0/500 | 0/500 |
| Benign anomaly branch alone | 25.25% | 5.24% | 0.4831 | 0/500 | 500/500 |
| Post-hoc union (10% + 5%) | 54.34% | 1.96% | 0.6980 | 0/500 | 487/500 |

These figures support only a hypothesis for future testing, not superiority or novelty. Method choice and budget allocation were influenced by inspection of this same development set. The single-branch and combined models independently select thresholds by inner macro-F1, and cap matching does not make observed outer operating points identical. One seed provides no uncertainty estimate. See `runs/xgb_anomaly_matched15_posthoc/results.json`.

Under the stricter original 5% total inner cap, the 2.5%+2.5% union flagged zero attack-labeled rows in the original missed capture; a post-hoc 1%+4% split also flagged zero. The 0%+5% split flagged 487 LOIC-UDP but missed all HOIC and missed all attacks in two other held-out capture days. Those runs show that changing the cap allocation changes the trade-off; no single setting demonstrated reliable detection across captures. Previous result `runs/xgb_anomaly_union_diagnostic/` stores a SHA-256 for the evaluator version before cap/output CLI options were added; that historical script version was not separately archived.

## What the threshold cap proves

For a given inner capture, define A as the event that the supervised branch flags a benign-labeled row, and B as the same event for the anomaly branch. The union bound gives `FPR(A or B) <= FPR(A) + FPR(B)`. Thus if each branch has an observed inner-sample FPR no greater than its own selected cap, their union's observed FPR on that same sample is no greater than the sum of those caps. This is a finite-sample identity for the observed rows, **not** a confidence bound or a guarantee for a future capture. The thresholds are optimized on those same inner labels.

## Research inference and remaining work

The union artifacts are fitted on all development rows; both thresholds are chosen from the same development out-of-fold predictions. They are not independent models for performance evaluation. Only load trusted joblib artifacts. For compatible 23-column flow data, from `backend`:

    python -m research.predict_union_detector research/runs/xgb_anomaly_union_10_5_posthoc/union_detector.joblib INPUT.csv OUTPUT.csv

Output contains both component scores and branch flags; the anomaly rank is not a probability and no flag establishes an attack. The input extractor and feature units must match those used for training. Research inference remains outside the desktop app.

The next test requires genuinely new independently documented captures and labels, a fixed operating budget and feature pipeline chosen before viewing them, multiple seeds, and matched supervised/anomaly/union baselines. Include both seen and unseen attack families across multiple captures; verify feature definitions and packet provenance. HOIC remains completely missed in this diagnostic, and investigator benefit has not been measured. HIKARI and TII were previously examined and must not be reused as untouched final tests.
