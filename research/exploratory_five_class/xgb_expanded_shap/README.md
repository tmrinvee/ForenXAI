# Exploratory five-class XGBoost TreeSHAP

**These explanations describe the exploratory model, not verified attack findings.** Its candidate flow labels are unverified, the feature extractor has known defects, and validation and training flows share captures. The class distribution is artificially sampled and does not represent real traffic. TreeSHAP is an attribution under its tree-path-dependent assumptions, not evidence of causation. In particular, highly correlated features and artifacts may affect the attribution.

The script used the saved expanded XGBoost model and the exact saved training imputer, scaler, feature order and class ordering. It selected 1,024 of 3,268 previously inspected validation flows uniformly without replacement (seed 42). Their provisional labels comprised 17 Benign, 252 DoS, 244 DDoS, 258 Brute Force and 253 Reconnaissance flows; the small benign sample cannot support a meaningful benign-specific generalization.

For every sampled flow and each of its five class outputs, the script checked that SHAP baseline plus feature contributions reconstruct the XGBoost raw margin. The largest absolute error was **0.00000430**. Applying softmax to the five reconstructed margins matched the model's class probabilities within **0.000000239**. Contributions are in raw margin units, not probability changes. This check verifies numerical consistency for these sampled outputs, not the correctness of labels, model, extractor, or forensic interpretation.

The [global figure](global_feature_importance.png) ranks features by their mean absolute SHAP contribution across sampled flows and all five class outputs. The [local figure](local_first_flow.png) explains the first sampled flow's predicted class. The [importance table](feature_importance.csv) gives separate mean absolute contributions for each class output. [Metadata](shap_metadata.json) records file hashes, library versions, data scope and numerical checks; [sample rows](sample_rows.csv) contain capture identifiers and should be reviewed before sharing.

To recreate from the `backend` directory, supply a **new** output path and use only trusted locally trained joblib artifacts:

```sh
MPLBACKEND=Agg OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
 .venv/bin/python -m research.exploratory_expanded_shap \
 --data-dir ../research/exploratory_five_class \
 --output ../research/exploratory_five_class/xgb_expanded_shap_new \
 --trust-local-artifacts
```

The hashes provide consistency with the recorded artifacts; they do not independently authenticate those artifacts.
