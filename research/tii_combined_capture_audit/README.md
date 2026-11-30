# TII capture-to-author-flow similarity audit

This diagnostic compares locally generated flow tables against the original
TII-SSRC-23 published flow CSV. It is **not a trained model, a performance
figure, or independently verified ground truth**. It does not fulfill the
nine-class study's training-data requirements.

## Scope and findings

Ten PCAPs in `input_manifest.json` produced 136,960 candidate local flow rows
using the prototype Java extraction described in
[the extractor audit](../TII_DNS_EXTRACTOR_AUDIT.md). The information-gathering
capture timed out during extraction, and the subsequently obtained audio capture
was not included. As a result this audit makes no claim about either. The
prototype build/configuration and platform equivalence are not yet validated
for the full study or desktop application.

The audit scanned all 8,656,767 rows of the authors' `data.csv.zip`. Matching
flow IDs and endpoint fields exactly and 79 numeric non-label features within
absolute and relative tolerance `1e-12` produced:

- 135,062 local rows with one author candidate and no candidate duplication on
  the author's side;
- 93 ambiguous local rows; and
- 1,805 unmatched local rows.

The 93 ambiguous rows and 1,800 of the unmatched rows came from the HTTP DoS
capture; the rest of the unmatched rows came from background (1) and Telnet
brute-force (4). See `per_capture.csv`. `candidate_source_labels.csv` reports
author labels for unique candidates: these samples cover benign/background,
text, brute-force, DoS and Mirai DDoS scenarios. They do not provide verified
coverage for all nine requested categories.

`candidate_pairs_for_review.csv` records the local combined CSV and author
CSV row numbers (header is row 1), the labels on candidate author rows, and
whether each pair is unique from both sides. `author_match_summary.json`
records the comparison, source/archive hashes and aggregate counts;
`input_manifest.json` preserves capture and individual flow-table hashes and
combination order; `summary_metadata.json` records the derived table hashes.
Exact explicit NaN values are treated as matching NaN values; such fields add
no distinguishing evidence. Numeric malformed or empty input is rejected.

The combined table is a temporary generated artifact, not stored a second
time. Its SHA-256 is recorded, and its per-capture source tables remain under
`datasets/TII-SSRC-23/derived/cicflowmeter_prototype/`. An input hash shows file
integrity and can help reproduce the batch, but cannot prove the declared
PCAP-to-table relationship. Local hashes were recorded rather than compared to
publisher-provided cryptographic checksums.

## Regeneration

The code used for this scan was `backend/research/tii_feature_match_audit.py`
SHA-256 `83d2824554127b1635f885b3cb9f3a3b90df2369f4ffbb56f9af2ae4550937ad`.
A researcher can reconstruct the batch in a new temporary directory from
`input_manifest.json`, then audit it, from `backend`:

```sh
.venv/bin/python - <<'PY'
import json
from pathlib import Path
from research.tii_combine_extractions import combine

manifest = json.loads(Path('../research/tii_combined_capture_audit/input_manifest.json').read_text())
entries = [(e['capture_id'], e['pcap_path'], e['local_csv_path']) for e in manifest['captures']]
result = combine(entries, '/private/tmp/tii_batch_reproduced')
if result['combined_csv_sha256'] != manifest['combined_csv_sha256']:
    raise ValueError('Reconstructed batch hash differs; investigate before proceeding')
PY
.venv/bin/python -m research.tii_feature_match_audit \
  --local-csv /private/tmp/tii_batch_reproduced/local_flows.csv \
  --published-zip ../datasets/TII-SSRC-23/data.csv.zip \
  --output /private/tmp/tii_author_audit_reproduced
.venv/bin/python -m research.tii_audit_capture_summary \
  --batch /private/tmp/tii_batch_reproduced \
  --audit /private/tmp/tii_author_audit_reproduced \
  --output /private/tmp/tii_summary_reproduced
```

Each output directory must be new. The manifest uses the absolute paths on
this Mac; change those paths if the data is moved, but verify every recorded
hash. The author scan expands a roughly 5 GB CSV and takes several minutes.
For the input and matching contract, see
[the matching tool documentation](../../backend/research/TII_FEATURE_MATCH_AUDIT.md).

## Necessary review

The match **excludes timestamps** because the publisher's display timezone and
the PCAP clock still need independent verification. Similar features and a
one-to-one candidate do not establish correct flow boundaries, source capture
identity, source label correctness, or independent packet-to-flow ground
truth. A filename or candidate class must not automatically label every flow.
Review source labels, clocks, session splits and association errors before
creating training labels; preserve and investigate unmatched and ambiguous
rows. Other required source datasets, external test captures and nine-class
coverage remain outstanding. These results do not validate deployed models,
SHAP explanations, forensic conclusions, or any performance claim.
