# Five-class PCAP research protocol

This describes the **gated independent research workflow**; it is not evidence that five classes yield the best performance. A separate TII-only exploratory model was trained and is the default desktop model, but it does not satisfy this independent-study protocol. The classes are Benign, DoS, DDoS, Brute Force and Reconnaissance. The categories do not identify exploits, web attacks, MITM or exfiltration. Evaluate any claim of performance on documented, independent captures before reporting it.

The input must contain independently reviewed associations between original PCAP flows and source labels. After review, map a verified source label to a **canonical** category named in the following declaration; the declaration is the identity mapping for the canonical categories, not a mapping of every dataset's raw label string. Preserve the original dataset label, mapping rationale and flow association in the upstream evidence ledger. Excluded or uncertain labels must not be mapped to Benign. Comparable-sounding dataset labels do not by themselves establish comparable attack semantics.

```json
"class_order": ["Benign", "DoS", "DDoS", "Brute Force", "Reconnaissance"],
"source_label_mapping": {
  "Benign": "Benign", "DoS": "DoS", "DDoS": "DDoS",
  "Brute Force": "Brute Force", "Reconnaissance": "Reconnaissance"
}
```

Each split CSV's `Label` must already contain a reviewed canonical value. The runner rejects missing, extra or reordered manifest classes, a different mapping, unknown row labels, missing training, validation or internal-test classes, invalid hash declarations and overlapping capture or session identifiers. The remaining manifest, extractor, provenance and holdout contract is described in [NINE_CLASS_EXPERIMENT.md](NINE_CLASS_EXPERIMENT.md). These checks detect inconsistencies; they do not verify that labels, extraction, capture identifiers or independence are correct. Test and external capture associations are checked when their data is opened for evaluation. External sources remain the previously approved HIKARI-2021 and Unraveled; report their class support and avoid unsupported class claims.

Five baseline families are ranked on validation macro-F1. Two predefined class-weight modifications of the first family are tried; if neither improves its baseline, both modifications of the second family are tried. The winner must strictly beat the first baseline on validation, otherwise that baseline is retained. Selection is frozen before holdout files are opened. Unequal search opportunities and a single validation split do not establish general model-family superiority. Record per-class and per-capture results as well as aggregate metrics, and do not use holdout results to retune the selected model.

```sh
cd backend
.venv/bin/python -m research.five_class_experiment train --manifest /path/to/reviewed-manifest.json --output /path/to/new-run
.venv/bin/python -m research.five_class_experiment evaluate --manifest /path/to/reviewed-manifest.json --output /path/to/new-run --trust-local-artifacts
```

Only use `--trust-local-artifacts` with artifacts you trust: joblib/pickle loading can execute code. Synthetic tests check the code path only; they are not study results. No verified, capture-disjoint five-class study has been completed here. Current candidate labels, capture/session independence, and common-extractor behavior need validation; reconnaissance currently has limited capture-group support. TreeSHAP consistency has been checked for the exploratory artifact used by the desktop apps, but that does not validate its labels or PCAP extractor.

For a reviewed, locally trusted frozen Random Forest or XGBoost model, the
research TreeSHAP helper can be run as follows:

```sh
.venv/bin/python -m research.five_class_tree_shap --manifest /path/to/reviewed-manifest.json --run /path/to/new-run --split validation --output /path/to/new-shap-output --trust-local-artifacts
```

The helper checks the frozen artifacts and per-class additive reconstruction.
Synthetic tests cover the two tree families; no verified independent-study five-class explanations
have been created. Neural-model explanations require a separately validated
method. All SHAP outputs explain the model, not the underlying cause of an event.
