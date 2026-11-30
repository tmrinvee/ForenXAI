# Exploratory XGBoost follow-up: training-row cross-validation

**These are not validated model-performance figures.** The candidate flow labels are unverified, the feature extractor has known defects, and the same captures (possibly the same sessions) are present in all partitions and folds. The classes are artificially sampled. The validation set and the earlier test set were inspected previously. Do not use this experiment to claim superiority on unseen captures or to deploy a model.

## Method

Using the exact previously assigned training rows only, compare the original XGBoost against seven previously tried configurations with three-fold stratified cross-validation. Folds group exact duplicate feature vectors; they do **not** group captures or sessions. Each fold fits imputation and scaling on its own training fold. Aggregate out-of-fold predictions cover 203 benign and 9,600 attack-labelled rows. Select the highest aggregate macro-F1 among configurations with no more benign false positives and no more attacks predicted benign than the original on the same out-of-fold rows. These constraints and candidates are recorded in `plan_before_cv.json`.

This follow-up's selection uses no validation or test scores during its execution. However, the configurations had already been tested on validation in an earlier tuning exercise, so the configuration list is informed by prior validation inspection. The CV results are exploratory model-selection data, not an independent evaluation. After selection and saving, the selected model and original were scored on the previously inspected validation rows as a diagnostic only. The previously inspected test rows were not scored in this run.

| Metric | Original, training OOF | Selected, training OOF | Original, reused validation | Selected, reused validation |
| --- | ---: | ---: | ---: | ---: |
| Macro-F1 | 98.2463% | 98.8811% | 98.8448% | 98.8427% |
| Benign false positives | 22/203 | 15/203 | 4/68 | 3/68 |
| Attacks predicted benign | 3/9,600 | 2/9,600 | 0/3,200 | 3/3,200 |
| Accuracy | See `training_cv_trials.csv` | See `training_cv_trials.csv` | 99.2656% | 99.5716% |

Selected trial 4 is a standard XGBoost configuration: 128 estimators, maximum depth 6 and learning rate 0.05. The selected model showed improvements on the training folds; on reused validation, accuracy and the benign false-positive count improved, while macro-F1 fell slightly and three attack-labelled flows were predicted benign. These mixed, capture-overlapping results do not support general superiority.

`training_cv_trials.csv` and `cv_selection_before_validation.json` retain all trials, pooled and fold metrics. `validation_diagnostic.json` contains the validation confusion matrices and per-class statistics. `selected_xgboost.joblib` requires the matching prior `../model_results/preprocessor.joblib` and must remain experimental. The reproducible source is `backend/research/exploratory_xgboost_train_cv.py` and it intentionally refuses to overwrite this output directory.
