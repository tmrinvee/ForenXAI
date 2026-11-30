# FORENXAI: proposed contribution and related work

This is a preliminary literature review, not an exhaustive search or proof of
novelty. It describes a proposed thesis contribution and records the evidence
needed before it can be claimed as a demonstrated result.

## Proposed contribution

Develop and evaluate an investigator-facing workflow that brings together
PCAP-derived five-class flow predictions, explanation of the predicted class,
review-priority reasoning, candidate links back to capture evidence, sourced
investigation guidance, and recorded investigator decisions. Evaluate the
workflow using the project's approved datasets and target desktop platforms.

This is a potential **application and integration contribution**. A claim that
the combination is unique requires a broader, systematic comparison against
prior work. It is not, by itself, evidence of a new machine-learning algorithm,
forensic method, or improved detection performance.

## Relevant existing work

| Work | Reported overlap | Implication |
| --- | --- | --- |
| Guizani et al., [A method for forensic-ready intrusion detection using explainable learning, prediction-aware graph modeling, and counterfactual analysis](https://doi.org/10.1016/j.mex.2026.103992), 2026 | Multiclass prediction, SHAP and LIME, flow ranking and forensic decision analysis in one pipeline. | Multiclass XAI plus forensic ranking is not new by itself. |
| Islam and Saha, [From Detection to Response: A Deep Learning and Retrieval-Augmented Generation Framework for Network Intrusion Mitigation](https://arxiv.org/abs/2605.17960), 2026, preprint | Flow-based detection with explanation-aware retrieval and locally generated, cited mitigation reports. | IDS plus sourced RAG recommendations is not new by itself. |
| Vela Alonso and Pellicer, [Network Intrusion Forensic Detection System with Explainable Artificial Intelligence and Digital Chain of Custody](https://arxiv.org/abs/2611.06173), 2026, preprint | Multiclass XGBoost, SHAP, PCAP evidence, model integrity checks and a digital chain of custody. | Explainable detection combined with forensic evidence handling is not new by itself. |
| Wei et al., [xNIDS: Explaining Deep Learning-based Network Intrusion Detection Systems for Active Intrusion Responses](https://www.usenix.org/conference/usenixsecurity23/presentation/wei-feng), USENIX Security 2023 | Explanations of intrusion detection with actionable response and evaluation of explanation properties. | Explainable detection and actionable response are existing research directions. |

Each paper should be read in full before making a detailed feature-by-feature
comparison. The two arXiv papers are preprints; their reported results should
not be treated as independently verified facts.

## What can be claimed now

- The project has implemented an investigator workflow with current-model
  predictions, explanation, priority rationale, candidate evidence references,
  review comments and curated recommendations. These are prototype capabilities;
  see [implementation status](APP_REQUIREMENTS_STATUS.md) for limits.
- Both desktop packages use an exploratory five-class XGBoost model. The
  five-model comparison and modification results are exploratory: candidate labels
  and extractor compatibility are unverified, and train and test share captures.
  They do not establish independent performance or general superiority.
- The default guidance is curated content, not RAG. Optional local RAG exists
  but requires a separately installed model and has not yet been validated for
  accuracy or usefulness.
- Flow-to-packet references are candidates, and priority scores are heuristics;
  neither should be described as a proven attack or calibrated severity.
  SHAP explains model output under its assumptions, not the causes of an attack.

An accurate proposed thesis statement is:

> This study proposes an investigator-facing network-forensics workflow that
> combines five-class traffic classification, model explanations, candidate
> evidence references, priority rationale, sourced guidance, and investigator
> review. Its detection performance, evidence-link accuracy, recommendation
> quality, and practical value must be evaluated before effectiveness or
> superiority is claimed.

The current five-class model's TreeSHAP additive reconstruction was checked
on sampled candidate validation flows. This calculation-level check does not
validate the labels, feature extraction, predictive accuracy, or causal claims.
See [XAI status](APP_REQUIREMENTS_STATUS.md#xai-mathematical-validation).

## Evidence required for a stronger thesis contribution

1. Obtain and document verified labels and the common extraction process for
   the selected datasets; train five models with capture-separated splits and
   a predeclared external evaluation, and report per-class metrics and uncertainty.
   Earlier binary work inspected some HIKARI/TII data, so describe that history
   and use independently documented, previously uninspected captures for a
   strong independence claim.
2. Apply the predeclared model selection and modification process without
   tuning on the test sets. Compare fairly with equivalently tuned baselines;
   report results even if modification does not improve performance.
3. Verify the integrated five-class model's feature parity, explanations, output
   and exports on real macOS and Windows systems. Validate capture-to-flow/packet links using independent ground truth.
4. Verify recommendation citations and factual support with domain experts;
   evaluate optional RAG against suitable non-RAG baselines rather than assuming
   that citations alone prove grounding.
5. Use a preplanned investigator study to measure actual benefit, such as
   evidence-location accuracy, correct triage decisions, investigation time,
   usability and appropriately described limitations. Thirty evaluators and
   five experts may provide useful feedback; their participation alone does not
   demonstrate effectiveness.

For a concrete evaluation, prepare independently labeled cases and a reference
set of packet-to-flow links and expected analyst actions. Where appropriate,
have investigators review matched cases both with the complete workflow and
with a suitable comparison condition such as predictions and basic flow details
without explanations, priority or guidance. Counterbalance order and comparable
case difficulty to reduce learning effects. Record predeclared measures: correct
attack-family and evidence-location decisions, investigation time, missed or
incorrect packet links, recommendation factual support and applicability,
and investigator usability feedback. Separate the 30 general evaluators'
usability feedback from the five network professionals' technical assessment;
report sample limitations and avoid claiming a statistically proven benefit
unless the study design and data support it. On the model side, report all five
classes' precision, recall and F1, macro-F1, benign false-positive rate and
capture-level results; explicitly state missing classes and uncertainty.

Only after those checks would statements about measured accuracy, improvement,
generalization, workflow benefit, or mathematical novelty be defensible.
