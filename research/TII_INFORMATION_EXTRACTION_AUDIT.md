# TII information-gathering PCAP: prototype extraction

On 28 November 2026 the author-provided information-gathering PCAP was
processed with the experimental Java CICFlowMeter 4.0 ARM macOS build
described in [TII_DNS_EXTRACTOR_AUDIT.md](TII_DNS_EXTRACTOR_AUDIT.md). The
first attempt had timed out; the retry completed and reported processing
3,959,267 packets. The Java extractor's own counters said all were valid;
that self-report is **not** an independent packet-coverage audit.

The source capture's SHA-256 is
`437ab1dc709c4f0ea0a4eaa0b0797e74ed58b0f4e5845694b57f24e3670cc13a`.
The generated flow CSV contains 1,038,393 data rows, with SHA-256
`8b5e3d15411859c182bcf85e72ca375d26cabcc4e7a31a9228c08989721ce41b`.
The source path, output path and checksums are recorded in
`datasets/TII-SSRC-23/derived/cicflowmeter_prototype/manifest.json`.

The PCAP filename indicates a scenario, not independently validated labels
for its flows. The prototype native library has unresolved symbols and a
layout-sensitive source modification; its production suitability, equivalence
across platforms, feature definitions and handling of non-TCP/UDP traffic have
not been validated. The output is diagnostic only and must not be used as
training data or presented as a model result.

## Systematic sample against the authors' labeled table

For a preliminary association diagnostic, select every 100th data row of the
prototype flow table, starting at the first data row. This produced 10,384
rows (sample SHA-256
`22fcbc654a3babe263d7204ef5099ec2c2cb45d7238e7059c58f857a02b28854`).
The sample is systematic and not necessarily representative. The source
published archive's SHA-256 is
`0b8469e52cd2b0e4a34be93d6d991ccd7bd4cba745d0eae1e709c29173d47103`.

The existing `tii_feature_match_audit.py` compared these rows against all
8,656,767 rows of the authors' table using exact flow ID and IP fields and
numeric-feature tolerance `rtol=atol=1e-12`; timestamp and labels were
excluded. All 10,384 sampled rows had one unique candidate, zero were
ambiguous, and zero were unmatched. Every matched author's row carried the
source labels `Malicious / Information Gathering / Information Gathering`.
Candidate row indices and machine-readable results are in
`research/tii_information_sample_audit/`.

These are candidate source-label associations, not independently verified
ground truth; the apparent match does not establish clock interpretation,
packet-to-flow identity, extractor correctness, training suitability or
performance. No conclusion is made about the unsampled 1,028,009 rows.

Reproduce from the project root using a fresh temporary output directory:

```sh
python3 - <<'PY'
from pathlib import Path
source = Path('datasets/TII-SSRC-23/derived/cicflowmeter_prototype/information_gathering.pcap_Flow.csv')
sample = Path('/private/tmp/tii_information_every_100th.csv')
with source.open('rb') as src, sample.open('xb') as dst:
    dst.write(src.readline())
    for index, line in enumerate(src):
        if index % 100 == 0:
            dst.write(line)
PY
cd backend
.venv/bin/python -m research.tii_feature_match_audit \
  --local-csv /private/tmp/tii_information_every_100th.csv \
  --published-zip ../datasets/TII-SSRC-23/data.csv.zip \
  --output /private/tmp/tii_information_sample_audit_reproduced
```
