# Investigator comparison: protocol draft

Status: **not yet conducted or approved**. No participants, outcomes, or claims of benefit are provided here. Follow the institution's research ethics and consent requirements before collecting human data. Use anonymized participant IDs and do not include identifying details in responses.

## Research question

For the same case findings and evidence, do grouped incident timelines improve investigators' ability to find and trace specified observations compared with a flat flow list, and what workload or errors result?

## Materials and design

1. Obtain at least two comparable capture scenarios with independently documented ground truth. Keep the original evidence, capture digest, scenario construction logs, the exact packets and relevant events. Include unrelated flows, repeated tuples, overlapping windows, missing evidence, and benign activity. Do not assume a model's predicted class is ground truth.
2. Define tasks and answer keys independently of model output. Examples: identify the initiating host for a documented sequence, identify candidate records to inspect, and verify the original packet ordinal/hash. The answer key must distinguish verified packet identity from unverified packet-to-ML-flow membership.
3. From the same `analysis.json`, run `python -m research.investigator_study materials CASE_ANALYSIS.json OUTPUT_DIR`. The generator supplies matched `flow.html` and `grouped.html` views of the same flow findings, timestamps, endpoint addresses, model labels and candidate packet references. Grouping is the treatment; neither HTML view validates packet-flow membership. The tool emits local files only. If using real cases, remove or properly protect sensitive IPs and evidence before sharing.
4. Use a within-participant, counterbalanced design with at least two cases. For half of participants show flow-first on Case A and grouped on Case B; reverse for the other half. Randomize or balance order; do not show both versions of the same case to a participant before they answer. Give equivalent training and the same time limit, evidence and tasks.
5. Record each participant's task answer and elapsed seconds in `responses.csv` as `participant_id,case_id,condition,task_id,response,elapsed_seconds`; condition is `flow` or `grouped`. Put no names, contact details, raw notes or IP addresses other than the task response in that file. Use anonymous IDs; retain consent records separately as required by the institution.
6. Prepare `answer_key.json` as `{"tasks":[{"case_id":"A","task_id":"1","expected":"192.0.2.1"}]}`. The provided scorer supports exact text/number answers only (case-insensitive); use separately documented adjudication for sets of packet IDs or partial credit. Run `python -m research.investigator_study summarize answer_key.json responses.csv report.json`.

## Outcomes and safeguards

Predefine primary outcomes before collecting responses: participant-level accuracy and task time, with traceability correctness as a separate outcome. Log the number of displayed findings and selection errors. The included tool returns **descriptive** paired participant means; it does not account for task difficulty, missing responses, order effects, or statistical uncertainty. Choose a sample size and analysis with a qualified adviser before the study. Report novice and expert findings separately and do not infer benefit from a mock or synthetic test alone. Document exclusions and all deviations. Never assert improved investigator performance until actual observations support it.

## Synthetic pilot fixtures

`research/study/synthetic_pilot` contains two tiny generated PCAPs, paired flow/grouped HTML views, task wording, and an answer key. The inputs use documentation-only IP addresses, hand-written predictions and synthetic SYN records; they are **not real attack data, model inference, or participant outcomes**. These fixtures exercise the mechanics of the protocol, not investigator benefit. Regenerate into a new empty directory with `python -m research.study.make_fixtures OUTPUT_DIR`. Share only the intended participant view, task wording and evidence; do not share the answer key before responses. For example, verify the first saved packet record with:

```
python -m research.verify_packet research/study/synthetic_pilot/A/analysis.json research/study/synthetic_pilot/A/evidence.pcap 1
```

This verifies capture and packet identity, not the correctness of any packet-to-CICFlowMeter-flow association.
