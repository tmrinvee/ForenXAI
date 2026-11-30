# Exploratory flow-feature audit

`audit_flow_features.py` profiles the 76 numerical measurement columns emitted by the local CICFlowMeter prototype. It deliberately excludes flow IDs, addresses, ports, protocol, timestamps and labels from the **candidate** set, to avoid directly using capture identifiers and to defer treating protocol as an ordered number. This initial conservative set is not a claim that every excluded field is inherently unusable, nor that every included field is appropriate. Feature definitions, units, direction, packet membership and missing-value semantics must be verified against a common extractor before freezing the schema.

Run on development-source CSVs only, never held-out test or external captures:

```sh
backend/.venv/bin/python backend/research/audit_flow_features.py \
  datasets/TII-SSRC-23/derived/cicflowmeter_prototype/*.csv \
  --output research/TII_PROTOTYPE_FEATURE_AUDIT.json
```

The command refuses to overwrite its report. The report includes SHA-256 hashes of each flow CSV, row counts, and per-capture and pooled per-feature finite, missing, nonfinite and malformed counts and finite extrema. Constant flags are descriptive. Files are read in chunks; no labels are read, invented, or assigned. Input hashes are checked again after each file is processed. The profile is exploratory, **not** a fitted transformer, model, measure of accuracy, or proof of flow/label/extractor correctness.

The captures included here are not yet documented as independent training partitions. Therefore these descriptive figures must not be used to tune feature selection or claim generalization; once a defensible capture/session split is fixed, repeat any data-dependent selection and learn imputation and scaling on the training partition only. `nine_class_experiment.py` already fits its median imputer and scaler on the training split and applies those frozen values to other partitions; it rejects a feature with no finite training values. Independent parity and ground-truth audits remain necessary before training or use in either desktop application.
