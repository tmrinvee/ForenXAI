# Five-class feasibility: unverified TII candidate inventory

This is an inventory, not verified labels, a split, a trained model, or proof that five classes perform best.

| Proposed class | Candidate flows | Captures (upper bound) | Candidates excluding unsupported MAC capture | Remaining captures (upper bound) |
| --- | ---: | ---: | ---: | ---: |
| Benign | 241 | 2 | 241 | 2 |
| DoS | 82,288 | 2 | 82,258 | 1 |
| DDoS | 17,989 | 2 | 17,989 | 2 |
| Brute Force | 34,544 | 4 | 34,544 | 4 |
| Reconnaissance | 10,384 | 1 | 10,384 | 1 |

Reconnaissance is based only on 10,384 systematic sample matches from one information-gathering capture, not all 1,038,393 prototype rows. The other 1,028,009 rows have unknown associations. The sample is not necessarily representative.

The ten-capture source excludes ambiguous and unmatched rows. All associations omit timestamps and remain unverified. The MAC DoS capture includes unsupported non-TCP/UDP traffic, so its 30 candidates are excluded from the later columns; that does not certify the remaining traffic or extractor.

Capture counts are upper bounds, not evidence of independent sessions. Benign and DDoS have two captures each; after excluding MAC DoS, DoS has one and reconnaissance one. Therefore this audited subset cannot supply capture-disjoint train, validation and test sets with all five classes. Audio and other approved datasets are not represented here. No performance figures follow from this inventory.

Reproduce using fresh output paths from the project root:

```sh
backend/.venv/bin/python backend/research/five_class_feasibility.py \
  --source research/tii_combined_capture_audit/candidate_source_labels.csv \
  --pairs research/tii_information_sample_audit/candidate_pairs_for_review.csv \
  --summary research/tii_information_sample_audit/summary.json \
  --extraction-manifest datasets/TII-SSRC-23/derived/cicflowmeter_prototype/manifest.json \
  --json /private/tmp/five-class-feasibility.json \
  --markdown /private/tmp/five-class-feasibility.md
```
