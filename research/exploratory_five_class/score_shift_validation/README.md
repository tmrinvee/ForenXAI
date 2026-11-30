# Exploratory validation-only score adjustment

**This is a post-hoc diagnostic, not an independent evaluation, a novelty claim, or evidence of general superiority.** The candidate labels remain unverified, the extractor has known defects, and the partitions share captures. The validation rows were repeatedly inspected during earlier model selection and again in this search. The earlier test has also been inspected and is not an untouched final test; it was not scored in this diagnostic.

The model is the earlier validation-selected XGBoost. The decision rule selects the class with the largest `predicted_probability × class_multiplier`. The class multipliers are fixed before prediction; the resulting adjusted scores are **not calibrated probabilities**. This is ordinary decision-score adjustment on a tuned XGBoost, not a new learning algorithm or an established methodological novelty.

We tried **2,401** multiplier combinations against this same validation set. This is a large, highly post-hoc search that favors the reported validation score and may not transfer to new data. We selected the highest validation macro-F1 among candidates with no more validation attack-as-benign or benign-as-attack errors than the original XGBoost; ties favor multipliers closer to one. The selected multipliers for **Benign, DoS, DDoS, Brute Force, Reconnaissance**, respectively, were **0.25, 1.25, 1, 1, 1**.

| Validation measure | Original XGBoost | Earlier tuned XGBoost | Tuned + adjusted scores |
|---|---:|---:|---:|
| Macro-F1 | 98.8448% | 99.1782% | 99.3366% |
| Accuracy | 99.2656% | 99.6634% | 99.6940% |
| Benign flows predicted as attacks | 4 / 68 | 3 / 68 | 3 / 68 |
| Attacks predicted benign | 0 | 1 | 0 |

The apparent gains are descriptive for these validation rows only, and benign estimates are especially unstable with just 68 examples. The search did not examine new test predictions. A meaningful performance claim requires verified labels, a validated common extractor, documented independent capture or session groups, selection frozen before an untouched test, and comparison using the same test and metrics.

`validation_diagnostic.json` contains the confusion matrices, metrics, selected multipliers and source hashes. `validation_grid.csv` records all attempted multipliers. Reproduce from `backend`:

```sh
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python -m research.exploratory_xgboost_score_shift \
  --data-dir ../research/exploratory_five_class \
  --prior ../research/exploratory_five_class/model_results \
  --followup ../research/exploratory_five_class/xgb_followup \
  --output /private/tmp/forenxai-score-adjust-new-run
```

Use an empty output directory. Repeated execution selected the same multipliers and returned the same reported validation figures.
