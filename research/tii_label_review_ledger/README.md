# TII label-review ledger and split readiness

This is a review aid, **not a training dataset or a verified split manifest**. It links each candidate in the ten-capture TII audit to a specific locally extracted flow row and to the matching published source row. Each ledger record is marked `UNVERIFIED`; it has no assigned session or split. The feature match excludes timestamps and does not verify source capture identity, packet-to-flow boundaries, the source label, or whether the capture contains another attack. The proposed taxonomy is a literal lookup of observed published label/type/subtype combinations, not a verified ground-truth label. Unknown source combinations remain unmapped. The information-gathering and audio captures were not included in this earlier audit.

The ledger contains 135,062 one-to-one candidate matches. It excludes 93 ambiguous local flows and 1,805 unmatched local flows. The tool verifies input PCAP and CSV hashes, the published archive hash, the audit hashes and row bounds. It detects duplicate purportedly unique matches and refuses to overwrite an output directory. Hash checks establish that files match prior records, not the truth of their contents or that one file was derived from another.

The numbers below are **unverified candidate support in this subset**, not counts of verified training examples. Capture counts are an upper bound on independent capture/session groups; related captures may share a session or scenario. The `mac_dos` capture includes unsupported non-TCP/UDP traffic, so its 30 candidate rows must not be assumed suitable for the intended IP-flow model.

| Proposed class | Candidate flows | Captures |
| --- | ---: | ---: |
| Benign | 241 | 2 |
| DoS | 82,288 | 2 |
| DDoS | 17,989 | 2 |
| Brute Force | 34,544 | 4 |
| Reconnaissance, Exploit, Web Attack, MITM, Exfiltration | 0 each | 0 each |

For a study requiring each class in capture-disjoint train, validation and test sets, at least three distinct verified capture groups per class are necessary but not sufficient. These counts do not satisfy that condition except potentially Brute Force, and independent sessions remain unverified for all classes. The nine-class runner requires every class in train and validation and does not require every class in test; absent test classes nonetheless cannot be evaluated. This audit does not cover other approved datasets or external-test readiness.

To regenerate from the repository's `backend` directory into a new output directory:

```sh
.venv/bin/python -m research.tii_label_review_ledger \
  --audit-dir ../research/tii_combined_capture_audit \
  --published-zip ../datasets/TII-SSRC-23/data.csv.zip \
  --output /private/tmp/tii-label-review-reproduced
```

Paths in the original `input_manifest.json` are local absolute paths. If data are moved, update the paths to identical files and preserve all original hashes. For every potential training example, establish and document the packet/flow-to-source-label correspondence and define independent session groups before producing any split; remove conflicting, unlinked, or unsupported flows. Independent verification and extractor validation remain necessary. No test or external observations should inform model selection.
