# Exploratory XGBoost with expanded training data

**These are exploratory results, not validated performance on new captures.** Candidate labels are unverified; the extractor has known defects; the splits share captures; and both validation and test had already been inspected. The class proportions were artificially sampled. Eight previous XGBoost configurations, six additional configurations here, and other diagnostics were explored on related data; the repeated selection can overfit these observations.

The prior original model used 9,803 training rows, including 203 benign flows. This run retained those rows and added 36,342 currently unassigned candidate flows, for **46,145 training rows**, again with 203 benign flows. All additional rows come from the same source captures and carry the same unverified-label and extractor caveats. In particular, the modified model benefits from additional training data and different XGBoost settings; this comparison does not identify the separate contribution of either change.

Validation and test each contain 3,268 flows, including 68 candidate benign flows. The program excluded both partitions' row identities and exact feature-vector hashes from the expanded training set. The [separate audit](independent_audit.json) reconstructed all training-row identities and verified zero overlap; shared captures and similar flows nonetheless remain. Validation was used to select the highest macro-F1 from six configurations subject to no more candidate benign false positives and no more candidate attack-as-benign errors than the original. The original model was the fallback. Selection was frozen before the separate test audit; the test had already been reported earlier and is not independent.

| Metric | Original | Expanded-training XGBoost |
| --- | ---: | ---: |
| Validation macro-F1 | 98.8448% | 99.4115% |
| Validation accuracy | 99.2656% | 99.7858% |
| Validation benign false positives | 4/68 (5.88%) | 3/68 (4.41%) |
| Validation attacks predicted benign | 0/3,200 | 0/3,200 |
| Previously inspected test macro-F1 | 98.6528% | 98.9522% |
| Previously inspected test accuracy | 99.3880% | 99.7552% |
| Previously inspected test benign false positives | 6/68 (8.82%) | 6/68 (8.82%) |
| Previously inspected test attacks predicted benign | 0/3,200 | 0/3,200 |

The selected standard XGBoost has 160 trees, maximum depth 5 and learning rate 0.06. It uses the earlier fitted preprocessor, which is required with `selected.joblib`. This is hyperparameter tuning with more candidate data, not a new algorithm. The 68-row benign denominator makes each error about 1.47 percentage points, and the observed test false-positive rate has not improved.

The [training script](../../../backend/research/exploratory_xgboost_expanded.py), [trial metrics](metrics.json), [training-row manifest](training_rows.csv), and [audit script](verify_expanded.py) preserve the selection and checks. Recreate training from the `backend` directory into a **new** output folder:

```sh
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv/bin/python -m research.exploratory_xgboost_expanded \
  --data-dir ../research/exploratory_five_class \
  --prior ../research/exploratory_five_class/model_results \
  --output ../research/exploratory_five_class/xgb_expanded_new
```

This artifact is the earlier standard XGBoost baseline; the desktop now uses a separately trained exploratory adaptive model. Integration does not establish reliability or support a general performance or novelty claim: those require verified source labels, a validated extractor, and a new capture/session-disjoint evaluation protocol.
