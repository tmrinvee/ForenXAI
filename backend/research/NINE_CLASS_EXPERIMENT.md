# Nine-class experiment: reproducible selection protocol

This is an executable protocol, **not a completed study**. It accepts research data only after PCAP source, extracted features, label associations, session grouping and extraction settings are independently verified. It does not create labels or prove the inputs correct. Available captures are insufficient at present; a successful run on synthetic fixtures is only a software test.

## Required input

Use CSV files with columns `Label`, `Dataset`, `CaptureID`, `CaptureSHA256`, `SessionID`, followed by the identical documented numeric features in the same units for all files. `CaptureSHA256` identifies the raw source capture; `SessionID` must group all related captures so related sessions stay in the same partition. These identifiers require independent provenance audit. Do not use IPs, labels, capture IDs, timestamps identifying a split, or other target/provenance leakage as features. Each capture ID and source hash must map to one dataset and capture. Duplicate flows across different files or incorrect source-label matches are not detectable by these checks alone.

The exact labels are Benign, DoS, DDoS, Reconnaissance, Brute Force, Exploit, Web Attack, MITM, and Exfiltration. Train and validation must contain examples of all nine classes. Test and external may lack classes; check support counts and avoid claims for missing classes. `Uncertain` is not a tenth trained class. Split raw captures / related sessions before training, validation, or internal test; hold Unraveled and HIKARI-2021 out as external tests and do not tune on them. External per-dataset scores are reported separately. An absent external class does not demonstrate detection of that class. The runner records which datasets were actually observed; results based on a subset do not support a claim about all six datasets.

Create a JSON manifest with this shape (replace every placeholder with actual verified values):

```json
{
  "feature_order": ["feature_one", "feature_two"],
  "extractor": {"version": "documented exact CICFlowMeter version", "executable_sha256": "REPLACE_WITH_64_LOWERCASE_HEX", "configuration_sha256": "REPLACE_WITH_64_LOWERCASE_HEX"},
  "label_provenance": "document the independent matching and audit record",
  "splits": {
    "train": {"path": "train.csv", "sha256": "REPLACE_WITH_64_LOWERCASE_HEX", "datasets": ["TII-SSRC-23", "UWF-ZeekData24", "TON_IoT", "NetsLab-5GORAN-IDD-v2"]},
    "validation": {"path": "validation.csv", "sha256": "REPLACE_WITH_64_LOWERCASE_HEX", "datasets": ["TII-SSRC-23"]},
    "test": {"path": "test.csv", "sha256": "REPLACE_WITH_64_LOWERCASE_HEX", "datasets": ["TII-SSRC-23"]},
    "external": {"path": "external.csv", "sha256": "REPLACE_WITH_64_LOWERCASE_HEX", "datasets": ["Unraveled", "HIKARI-2021"]}
  }
}
```

Paths can be absolute or relative to the manifest. Each hash is the digest of the exact CSV precommitted before model selection, not an extractor, labels or capture hash. The manifest declarations and hashes are records, not evidence by themselves of correct labeling or provenance. Maintain an independent record of the manifest and frozen result hashes. Avoid inspecting the content or outcomes of holdouts while developing the model.

## Execution

From `backend`, after installing `research/requirements-multiclass.txt`:

```sh
.venv/bin/python -m research.nine_class_experiment train --manifest /path/to/manifest.json --output /path/to/new-run
.venv/bin/python -m research.nine_class_experiment evaluate --manifest /path/to/manifest.json --output /path/to/new-run --trust-local-artifacts
```

The output directory must be new or empty. Training reads only training and validation CSVs, fits the imputer/scaler on training data, trains five baseline families, and ranks the original models by validation macro-F1. A training feature containing no finite observations causes an error instead of being silently filled with zero. It then tries two predefined class-weight variants on the first-ranked family. Only if neither strictly improves validation macro-F1 over that baseline does it try the same two variants on the second-ranked family. The overall selection must strictly exceed the first baseline's validation score; otherwise that original baseline remains selected. Ties among improved variants break alphabetically. No result, rank, improvement or change in false-positive rate is guaranteed. The runner checks hashes of source files, the manifest, and train/validation CSVs before and after fitting and refuses to freeze if they changed; input hashes are also checked before and after CSV parsing. These checks do not detect a file changed and restored between checks. All seven or nine fitted candidates, preprocessing parameters, versions, branch decision and digests are frozen before evaluation; test and external CSVs are opened only in the separate evaluation step. Re-run detection prevents accidental multiple test evaluations for a run. Evaluation checks each artifact hash, reports the frozen models on both holdouts, and does not reselect. Results are stored in `frozen.json`, `test_results.json`, and `external_results.json`.

**Security:** Random Forest artifacts use joblib/pickle and may execute arbitrary code during loading. `--trust-local-artifacts` is required for evaluation: use it only on a run you trained yourself on a trusted machine. Do not load a downloaded run. Hashes stored beside artifacts detect accidental changes but are not signatures and do not establish authenticity against an attacker who can change both.

The number of trees or epochs is equal for each fit within a family, but the first family, and conditionally the second, receive extra variants while the other families do not. This is an adaptive exploratory selection with unequal search opportunities; it does not establish superiority against comparably tuned baselines. Plan a separate comparison with predeclared equal search budgets and an untouched test before making broad superiority claims. The CNN and LSTM process the feature vector in column order, not a time series; do not call them packet-temporal models. Preprocessing, artifacts, runtime compatibility, and SHAP need further validation before desktop deployment.

## Paper-ready figures from recorded results

The plotted macro-F1 includes all nine classes, with zero assigned to a class with no ground-truth support. The JSON metrics also report `macro_f1_observed_classes`, averaged over ground-truth-supported classes only, and `macro_f1_true_or_predicted_classes`, averaged over the union of true and predicted classes. These are different quantities when unsupported classes are predicted. Check class support before comparing results across datasets; missing classes cannot establish detection capability. When no benign cases are present, the false-positive rate is undefined and no FPR chart is drawn. Figures are skipped if results do not exist. The helper checks internal metric/matrix consistency and links holdout files to the freeze hash, but cannot verify source, labels, extractor parity or independence.

## Explain the frozen selected tree

If the selected model is Random Forest or XGBoost, the following separate command generates SHAP data, metadata and global/local PNG and SVG figures for a reproducibly sampled set of validation flows. Choose a new output folder. Use a holdout split only after its frozen evaluation has completed; do not use explanations from the holdout to change model selection.

```sh
.venv/bin/python -m research.frozen_tree_shap --manifest /path/to/manifest.json --run /path/to/new-run --split validation --output /path/to/new-shap-output --trust-local-artifacts
```

The helper checks the frozen code, preprocessing, data and model hashes, uses the original preprocessing and verifies that each class's base plus all contributions reproduces the model output. Random Forest contributions are in class **probability**, whereas XGBoost contributions are in **raw class margin** before softmax. The global plot combines contributions to each flow's predicted class; it describes the sampled flows, not a causal effect or necessarily the whole population. The local plot shows the first sampled flow and up to fifteen contributions; the NPZ retains all features. Sample settings and additivity error are recorded. SHAP for a selected neural model remains unavailable until separately validated. Do not treat a SHA-256 match as proof of trustworthy origin, feature parity or correct labels. Output may contain sensitive capture-level information and should be reviewed before sharing.
