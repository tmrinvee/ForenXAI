# HOIC follow-up: development investigation

## What the data showed

The previously examined Wednesday-21 CSE development capture includes 500 HOIC-labeled, 500 LOIC-UDP-labeled, and 500 benign-labeled sampled flows. Under the earlier two-branch automatic threshold, zero HOIC and 487 LOIC-UDP flows were flagged. Neither HOIC nor LOIC-UDP occurs in the other training capture days for that fold. The capture and attack labels are confounded, so this is not proof of why the model missed HOIC.

A post-hoc feature inspection found no exact 23-feature hashes shared between HOIC and benign rows in this same sample, and their packet count and length distributions differed. Hash inequality does not validate ground truth, eliminate partial overlap, establish raw-packet provenance, or prove that a useful threshold transfers to other networks. Median supervised score was about 0.554 for HOIC versus an inner-selected threshold of 0.885; its median benign anomaly rank was about 0.391. Thus the inspected HOIC rows did not reach either previous detection threshold.

## Attempted lower-tail detector

`benign_tail_detector.py` fits empirical marginal lower-tail ranks on benign training flows and uses the maximum rarity over nonconstant features. The score is not a probability; common zero values are not automatically treated as rare. Nested capture experiments are in `runs/benign_tail_posthoc/results.json`. The previously examined HOIC feature distributions influenced the idea, so the results are post-hoc even though each outer capture was excluded from training and threshold selection.

The XGBoost-plus-tail and XGBoost-plus-Isolation-Forest-plus-tail settings both flagged 0/500 HOIC rows in the previously missed capture. The three-branch configuration also flagged 0/500 LOIC-UDP rows and had a 12.8% outer benign FPR in Friday-23. In this experiment the lower-tail addition did not solve the problem and was not selected for deployment. Empirical thresholds in training captures are not future FPR guarantees.

## Separate review quotas

`diverse_branch_review.py` explores prioritization rather than an automatic detection decision. For a complete case it selects the top 10% of rows by XGBoost score and top 10% by benign anomaly rank, taking their union. Overlap can leave capacity unused; ties are resolved by input row order. The number selected is at most the sum of the two quotas. Unselected rows are not benign or safe, and a selected row is not proof of an attack.

In the previously missed 1,500-row capture, the post-hoc quota comparison was:

| Review policy | HOIC selected | LOIC-UDP selected | Benign selected | Total selected |
|---|---:|---:|---:|---:|
| XGBoost top 20% | 295/500 | 0/500 | 5/500 | 300/1,500 |
| Anomaly top 20% | 0/500 | 299/500 | 1/500 | 300/1,500 |
| Separate top 10% + top 10% | 145/500 | 149/500 | 5/500 | 299/1,500 |

Across all five sampled capture days, the split policy selected 1,376 of 7,066 rows and surfaced 25.58% of attack-labeled rows; supervised top-20% surfaced 29.26%, and anomaly top-20% surfaced 23.22%. The split therefore improved representation of both labels in that one capture but did not beat supervised review on pooled attack coverage. These are review selections, not automatic detector recall. Stratified sampling changes the actual traffic mix, and tie-breaking can exploit row ordering accidentally. The policy was suggested after seeing these development outcomes; it is not an independent result or evidence of investigator benefit. See `runs/diverse_review_posthoc/results.json`. Its recorded code hash predates a CLI-only addition to `diverse_branch_review.py`; the historical file was not separately archived.

For a compatible complete case, the full-development research artifact can be used from `backend` (load only trusted joblib):

    python -m research.diverse_branch_review research/runs/xgb_anomaly_nested_diagnostic/fusion_1.0.joblib INPUT.csv OUTPUT.csv

The CSV must use the recorded 23 features with compatible extractor semantics. The output identifies separate branch selections. It is research-only and the desktop classifier remains unchanged.

## Still needed

The automatic detector has not been fixed for HOIC under the tested threshold policies. Establish source labels and packet/flow provenance, gather multiple independent captures containing HOIC and benign traffic across environments, freeze features and policy before viewing a new final set, and evaluate at stated review budgets and false-positive rates. Verify that rank ties and input ordering do not dominate outcomes. An investigator study is necessary to establish practical benefit.
