# Exploratory XGBoost follow-up

**This is an exploratory comparison, not evidence of performance on new captures.** The candidate labels are not independently verified, the feature extractor has known defects, and training and validation include flows from the same captures. The validation partition has already been inspected repeatedly during model selection. The previous within-capture test results were also already inspected. Neither split supports a general claim of superiority or an operational deployment decision.

The prior five-model diagnostic ranked XGBoost first by validation macro-F1. This follow-up keeps exactly its saved training and validation rows, fitted preprocessor and original XGBoost model. Eight additional ordinary XGBoost hyperparameter configurations were evaluated. Training used 9,803 rows; validation used 3,268, including only 68 candidate benign flows. No test rows were scored in the tuning script. The best validation macro-F1 was selected, with the original as a fallback and ties resolved in favor of the original or earliest trial. The selected configuration uses 128 trees, depth 5, learning rate 0.08, 0.85 row subsampling and 0.85 feature subsampling, compared with the original's 32 trees, depth 4 and learning rate 0.1. Both use the same multiclass objective and training data.

| Validation agreement with candidate labels | Original XGBoost | Selected trial 8 |
| --- | ---: | ---: |
| Macro-F1 | 98.8448% | 99.1782% |
| Accuracy | 99.2656% | 99.6634% |
| Benign flows predicted as attack | 4/68 (5.88%) | 3/68 (4.41%) |
| Attack flows predicted as benign | 0/3,200 | 1/3,200 |

The macro-F1 difference is 0.3333 percentage points on this repeatedly used validation partition. The one-flow change in false positives is highly sensitive to the small benign sample. The selected model is a hyperparameter-tuned standard XGBoost, not a newly invented XGBoost algorithm. All eight trials, class-level metrics and confusion matrices are retained in `metrics.json`; `trials.csv` is a compact trial table. `selected_xgboost.joblib` is the saved exploratory model. The preprocessor remains the prior run's `model_results/preprocessor.joblib` and is required when using the model.

## Previously inspected test comparison

After the validation selection was frozen, a separate audit compared both saved models on the earlier test partition. The test was already inspected in the prior experiment, shares captures with training, and has the same unverified labels and extractor limitations. It is not an independent evaluation.

| Within-capture test agreement with candidate labels | Original XGBoost | Selected trial 8 |
| --- | ---: | ---: |
| Macro-F1 | 98.6528% | 98.3847% |
| Accuracy | 99.3880% | 99.5410% |
| Benign flows predicted as attack | 6/68 (8.82%) | 6/68 (8.82%) |
| DoS flows predicted as benign | 0 | 3 |

The validation-selected model had higher accuracy but lower macro-F1 on that test, with the same measured benign false-positive rate and three additional candidate DoS flows predicted benign. These mixed results do not establish that the tuned model is generally superior. The complete independent audit, including the paired confusion matrices, is in [test_metrics.json](test_metrics.json).

Run from `backend`, choosing a new empty output path:

```sh
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv/bin/python -m research.exploratory_xgboost_followup \
  --data-dir ../research/exploratory_five_class \
  --prior ../research/exploratory_five_class/model_results \
  --output ../research/exploratory_five_class/xgb_followup_new
```

The script checks recorded hashes for the candidate CSV, original split assignments, fitted preprocessor and original model, verifies each row's feature-vector hash, and checks reproduction of the earlier baseline validation score before fitting. The metric file records dataset, split, preprocessor, script and selected-model hashes and software versions. The candidate dataset has artificially altered class proportions; its accuracy and false-positive measurements are not estimates of real-world workload. Evaluation requires verified labels, a validated common extractor, and independently documented capture/session-disjoint data.
