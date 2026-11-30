# FORENXAI revision: implementation and validation status

## Detection and class scope

Both handover folders use a hash-checked TII-only exploratory five-class adaptive XGBoost with its saved 76-feature imputer and scaler for new analyses. The labels, extractor semantics and capture-level independence are unverified; no result establishes future performance or a six-source validated model. Existing case records are retained. See `FIVE_CLASS_READINESS_UPDATE.md` and `exploratory_five_class/adaptive_vs_expanded/README.md`.

Suricata signature detection is supported alongside the five-class model. Suricata 8.0.7 and a separate rule file are required. The report includes alerts, protocol-event counts, and the rule-file SHA-256. Mac automatically enables the integration when the standard Homebrew executable and rule file exist; Windows requires configuration. Analysis uses an evidence copy and has a 60-second time limit. A controlled synthetic capture was tested on Mac; real Windows operation and representative evidence remain unverified. Signature alerts require investigation and a failed or unavailable scan is not a clean result.

## Triage and investigator review

Candidate incidents are sorted by a bounded, deterministic **review-priority heuristic** based on predicted non-benign flows, flow count, distinct destinations and review flags. It is not an attack classifier, a calibrated probability, a severity measure or evidence that an attack occurred. The API and report disclose the components and a sentence explaining each priority. Packet references are candidate five-tuple matches and can be missing, truncated or incorrect. The investigator can save a decision and notes, independently of automated output; reports include these reviews.

## Recommendations and retrieval-augmented generation

Default recommendations use class-indexed, curated NIST/MITRE context and investigator action templates. They are not RAG, and references do not establish that a model prediction is correct or that each action is endorsed verbatim. General NIST SP 800-61 Rev. 3 and SP 800-86 sources are included. All 15 non-benign legacy labels and the five-class labels have at least one relevant class-related source. Some references describe only a narrow example within a broad class; this does not establish comprehensive or case-specific coverage. See `RECOMMENDATION_SOURCE_REVIEW.md`.

An optional local RAG component can be explicitly enabled with `FORENXAI_RAG_ENABLED=1` after separately installing the optional local Qwen runtime/model. It retrieves from the small curated corpus for supported class contexts; generation remains unavailable without the separately supplied local model. It requires class-specific retrieved citation IDs and falls back to deterministic recommendations when disabled, unsupported, the model is unavailable, or output fails validation. Citation ID checks do not establish factual entailment; investigator review is necessary. The actual local model has not been exercised as part of the automated tests. Reference links and evidence links appear in the report; labels are predictions, and packet numbers are candidate matches.

## XAI mathematical validation

For a predicted class k, the TreeSHAP output obeys the raw-margin reconstruction

`margin_k = base_k + sum(phi_j,k for all model input features j)`.

The exploratory five-class model uses 76 features and its saved imputer/scaler; the adaptive artifact’s TreeSHAP was checked on 32 sampled candidate validation rows (see `exploratory_five_class/adaptive_vs_expanded/shap_check.json`). Numerical tests compare this identity with XGBoost's raw margin and compare softmax of all margins with `predict_proba`, using synthetic feature vectors and the current installed model. The UI displays only top contributions; the service retains the total over all features. The background uses tree-path-dependent behavior. Contributions describe the raw class score under the explainer's assumptions, not probability-point changes or causation. These tests do not validate feature extraction, predictive accuracy, the quality of the training labels or operational reliability.

## Outstanding work

- Obtain remaining approved PCAPs and ground truth; validate one common extractor and the capture-to-flow labels before training or external evaluation.
- Define capture/campaign-separated splits and a defensible shared class taxonomy; tune and evaluate baselines under documented comparable protocols, including per-class recall, macro-F1, false-positive counts and uncertainty.
- Review the proposed model and mathematical novelty with the mathematics adviser and validate that any formula matches the actual implementation and measured results.
- Test Suricata signature detection on representative PCAPs and a real Windows machine; the current macOS checks cover a synthetic PCAP and three approved captures.
- Review the expanded source corpus for case-specific adequacy; test optional local Qwen and RAG on the target devices and evaluate generated advice with investigators.
- End-to-end test both interfaces and PDF export on the intended operating systems. Mac backend smoke tests exercise a synthetic PCAP, reviews and report data; Windows was cross-compiled on macOS and has not been run on Windows. Mac/Windows extraction parity is not established.
