# FORENXAI research workflow

Both desktop packages use an exploratory five-class adaptive XGBoost model trained on a TII-only subset. See the [five-class results notebook](../../research/EXPLORATORY_FIVE_MODEL_COMPARISON.ipynb), [implementation status](../../research/APP_REQUIREMENTS_STATUS.md), and [readiness update](../../research/FIVE_CLASS_READINESS_UPDATE.md). Labels and extractor compatibility are unverified, and captures overlap across training and test splits; results are not independent performance evidence.

The [five-class research protocol](FIVE_CLASS_EXPERIMENT.md) describes the independent study still required. [Dataset scope](../../research/DATASET_SCOPE.md), [extractor compatibility](EXTRACTOR_COMPATIBILITY_AUDIT.md), and [label association](LABELED_FLOW_ASSOCIATION.md) record the relevant data and validation constraints. Retained shared research helpers may have historical names but support the five-class workflow. Load serialized models only from trusted sources.
