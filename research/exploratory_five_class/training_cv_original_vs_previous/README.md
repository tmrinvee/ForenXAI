# Exploratory XGBoost comparison within the original training data

**These are exploratory comparisons, not independent test results or estimates of performance on new captures.** Candidate labels have not been verified, the extractor has known defects, and capture or session groups are shared across folds. The data were sampled to a maximum per class, so they do not represent deployment prevalence. The modified configuration was previously selected using validation results; the analysis itself was performed after earlier test results were inspected. A stronger original XGBoost baseline could narrow or reverse the difference.

Five-fold cross-validation used only the original training rows. Exact feature-vector hashes were kept within a single fold, and the median imputer and scaler were refitted using each fold's training subset. The original validation and test rows were not scored in this analysis. Each validation fold had only **40 or 41 benign flows**, so one additional false positive changes the fold's benign false-positive rate by roughly 2.4–2.5 percentage points.

| Measurement | Original (mean across folds) | Previously selected modification (mean across folds) |
| --- | ---: | ---: |
| Macro-F1 | 98.279% | 98.934% |
| Accuracy | 99.296% | 99.612% |
| Benign false-positive rate | 10.305% | 6.878% |

The modified configuration had a higher macro-F1 in each of the five folds and a lower or equal benign false-positive rate in each fold. In total, the original classified 21 of 203 benign rows as attacks, compared with 14 of 203 for the modified model. Fold-level rates and confusion matrices are recorded in `metrics.json`. Fold scores are correlated because training subsets overlap, and their variation is not an independent confidence interval.

- `training_cv_comparison.png` and `.svg`: fold-level charts, labelled with the study limitations.
- `metrics.json`: configurations, fold results, exact input hashes, and software versions.
- `fold_assignments.csv`: exact training rows held out in each fold.
- `backend/research/exploratory_xgb_training_cv.py`: reproducible evaluation.
- `backend/research/plot_exploratory_xgb_training_cv.py`: reproducible figure generation.

From the `backend` directory, reproduce to a new empty output directory:

```sh
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv/bin/python -m research.exploratory_xgb_training_cv --data-dir ../research/exploratory_five_class --prior ../research/exploratory_five_class/model_results --output ../research/exploratory_five_class/training_cv_reproduction
MPLBACKEND=Agg .venv/bin/python -m research.plot_exploratory_xgb_training_cv ../research/exploratory_five_class/training_cv_reproduction
```
