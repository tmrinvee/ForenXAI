# TII locally extracted flow similarity audit

`tii_feature_match_audit.py` compares a locally extracted TII-SSRC-23 flow CSV
with the author's archived `data.csv` in a streaming scan. It is an audit aid,
not a model, ground-truth verification, capture identification or a producer
of training labels. An input using exactly the author's non-label feature
columns is needed. It deliberately excludes `Timestamp`, because the available
published and packet timestamps have an unresolved display offset. This
omission means that even a one-to-one candidate is **not a verified flow
association**. Feature agreement does not independently prove that the
published labels are correct.

```sh
cd backend
.venv/bin/python -m research.tii_feature_match_audit \
  --local-csv /absolute/path/to/locally_extracted_capture.csv \
  --published-zip ../datasets/TII-SSRC-23/data.csv.zip \
  --output /absolute/path/to/new_audit_folder
```

This may take several minutes: the compressed author archive expands to about
5 GB. `--chunksize` controls the number of author records in memory and defaults
to 50,000. Inputs are hashed before and after reading. The output consists of
`summary.json` and a `candidate_pairs_for_review.csv` with local and published
CSV row numbers (header is row 1) and the candidate author's labels. The
program compares the flow ID and source and destination IP text exactly, then
all other published non-label, non-timestamp features numerically with absolute
and relative tolerance of `1e-12`. Explicit `NaN` values compare equal to
one another; missing, undefined features therefore contribute no distinguishing
evidence. Empty or malformed numeric fields fail the audit. It calls a local
row unique only if the
local and published rows each have exactly one matching candidate. Candidate
labels are for review; the tool does not append them to a training CSV. Review
counts and use of the sample to guard against selection bias.

To audit multiple captures in one author-archive scan, combine their locally
extracted tables first. The combiner preserves headers and adds unique
`audit_capture_id` and `audit_original_row` columns. It records each PCAP and
CSV SHA-256 and rejects duplicate captures, reused flow tables and mismatched
headers. Its declarations and hashes do not prove the stated extraction
relationship. From `backend`:

```sh
.venv/bin/python -m research.tii_combine_extractions \
  --capture sourceA /path/to/sourceA.pcap /path/to/sourceA.csv \
  --capture sourceB /path/to/sourceB.pcap /path/to/sourceB.csv \
  --output /path/to/new-batch-folder
.venv/bin/python -m research.tii_feature_match_audit \
  --local-csv /path/to/new-batch-folder/local_flows.csv \
  --published-zip ../datasets/TII-SSRC-23/data.csv.zip \
  --output /path/to/new-audit-folder
```

The extra columns are ignored by matching but may be used to trace output row
numbers back to source captures. Keep extractor build/configuration hashes and
logs separately. Uniqueness includes duplicate candidates across all captures
in that batch. Run separate batches only after auditing duplicate candidates
across batches; uniqueness within one batch alone does not establish global
uniqueness.

Independently establish the extraction source and PCAP hash, timestamp and
clock interpretation, correct flow boundaries, label provenance, capture
identity, ambiguities, and class mapping before choosing and freezing train,
validation and held-out capture groups. Capture scenario names alone do not
label every flow. Record exclusions, and test association against independent
packet-level truth; this diagnostic is not a substitute for it.
