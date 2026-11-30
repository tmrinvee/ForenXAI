# FORENXAI project handover

This handover contains the application source and packages, the approved datasets currently available locally, and the five-class research materials. Saved application cases, runtime logs, Python virtual environments and disposable caches are excluded. The original working directory and its saved cases are not altered.

## Start the software

- macOS: read `FORENXAI-Mac/README.txt`, install Python 3.12 and Apple Command Line Tools, run `FORENXAI-Mac/1-SETUP.command`, then `FORENXAI-Mac/2-START.command`.
- Windows: read `FORENXAI-Windows/README.txt`. Install Python 3.12 and the separately required CICFlowMeter, jNetPcap, JDK, Maven, Wireshark and Npcap. Run `1-SETUP.cmd`, configure paths in `windows-settings.cmd`, then run `2-SETUP-EXTRACTOR.cmd` and `3-START.cmd`.

The Windows package has not been tested end to end on a Windows machine. The bundled test capture is synthetic and does not establish accuracy. Suricata and optional local Qwen RAG require separate installation/configuration.

## Combined attack analysis

The case report provides a short combined capture interpretation, predicted category counts, available TreeSHAP contributors, investigation recommendations and references. Detailed flow-level analysis remains available in the application. PDF and JSON exports include the combined summary, review priority, candidate flow and packet links, Suricata results when available, recommendations and detailed findings. JSON also includes all classified flows and available TreeSHAP explanations. Candidate associations are leads, not confirmed attacks or causation. Both desktop report views and PDF export include this analysis. Existing reports generate the summary from stored flow findings when opened.

## Developer and research materials

- `backend/` and `frontend/`: development source, model bundle, research scripts and tests.
- `FORENXAI-Mac/` and `FORENXAI-Windows/`: operating-system-specific distribution folders; keep each folder together.
- `datasets/`: retained source datasets, acquisition records and available PCAPs. Dataset presence does not imply labels or extraction are validated; check `research/DATASET_SCOPE.md`.
- `research/EXPLORATORY_FIVE_MODEL_COMPARISON.ipynb`: earlier five-class model comparison and figures. It does not contain the later adaptive comparison.
- `research/exploratory_five_class/adaptive_vs_expanded/`: latest ordinary-versus-adaptive comparison, selected model, recorded results, SHAP compatibility check and figure.
- `backend/research/adaptive_five_class_xgboost.py`: adaptive training objective; see `backend/research/ADAPTIVE_FIVE_CLASS_PROTOTYPE.md` for its assumptions and limitations.
- `research/FEATURE_ENGINEERING.ipynb` and `research/five_class_extractor_parity/`: feature and extraction audit.

The earlier standard-model directory retains its historical name for reproducibility. Some research helpers retain historical names because five-class scripts still import them. These are not alternative models selected by the desktop application.

## Current model and limitations

Both desktop folders contain the same five-class adaptive XGBoost model and saved 76-feature preprocessing. Its classes are Benign, DoS, DDoS, Brute Force and Reconnaissance. The model is exploratory: source labels and extractor compatibility are unverified and the reported evaluation reused captures across partitions. Do not present its results as independent validation or confirmed forensic findings. Preserve experiment records, feature definitions and input hashes when making changes.
