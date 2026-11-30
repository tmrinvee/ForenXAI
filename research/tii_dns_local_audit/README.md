# TII DNS locally generated flow similarity audit

The local DNS PCAP was processed by the prototype Java CICFlowMeter build
identified in `research/TII_DNS_EXTRACTOR_AUDIT.md`. Its output SHA-256 is
`c34364d1f579be7f336115d9b109592bcda191dc23ef17f83336ffa7afbd76ab`;
the author's source archive SHA-256 is in `summary.json`.

Scanning all 8,656,767 author rows found exactly one matching author candidate
for each of 22,179 local flows, with no ambiguous or unmatched rows, under the
feature comparison described in the summary. Every matched source row is
labeled Malicious / Bruteforce / Bruteforce DNS. The audit matched feature
values but deliberately did not compare timestamps. These are candidate
associations, **not verified flow labels or a model result**: clock/flow
boundaries, packet provenance, independent source-label accuracy and extractor
compatibility must still be verified. Unmatched and ambiguous candidates in
other captures should not be assigned a label based on their scenario name.

The scan used an initial scalar implementation of
`backend/research/tii_feature_match_audit.py`; that tool was subsequently
vectorized for larger batches while preserving the same matching conditions.
Review pairs are supplied for traceability, with CSV row numbers and source
labels rather than packet contents.
