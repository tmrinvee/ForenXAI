# TII-SSRC-23 DNS sample: label association assessment

This is a **data-provenance diagnostic**, not a trained model or a model
performance result. It does not provide the data needed for the nine-class
study and is not permission to use the peer-generated sample as locally
extracted training data.

The [TII dataset paper](https://arxiv.org/html/2310.10661) says that the
authors manually filtered background traffic from malicious captures, used
CICFlowMeter to extract flows, and labeled their published CSV by label,
traffic type and subtype. This is a useful source for their labeling procedure,
but filtering and scenario labels do not independently prove that every packet
or flow has the correct class.

## Data checked

- The author's `data.csv.zip`, available locally at
  `datasets/TII-SSRC-23/data.csv.zip`, SHA-256
  `0b8469e52cd2b0e4a34be93d6d991ccd7bd4cba745d0eae1e709c29173d47103`.
- A **separate, third-party-generated** sample named
  `bruteforce_dns.pcap_Flow.csv`, SHA-256
  `fdf5447bc3ce40c236d842ddcb1b342a73545ae8e27900740c5ec95e5fc0c932`.
  It was downloaded temporarily from the
  [ForenXAI datasets repository](https://github.com/CopingMoa/ForenXAI-datasets/tree/main/02_cicflowmeter_samples/v4/TII-SSRC-23/generated_csv).
  Its Git blob SHA-1 is `1bbf01bb4b1732d2952c91748234ae5cdcc6fded`,
  matching the repository tree inventory. That repository reports generating
  it from a DNS brute-force capture with CICFlowMeter v4 on Windows. Its
  README does not pin its CICFlowMeter source revision, and the hash of its
  input capture has not been independently established here.

## Observed comparison

The sample has 22,179 data rows and 84 headers, equal to the first 84 headers
of the author's CSV. All 8,656,767 author rows were scanned for sample flow
IDs. The sample rows were matched against author rows using the flow ID,
endpoint/protocol fields and numeric feature fields, excluding timestamp and
label. Numeric values were compared with relative and absolute tolerance
`1e-12`; string fields were compared exactly. Each sample row had exactly one
matching author row, and each matching author row matched exactly one sample
row. All 22,179 matched author rows carry `Malicious`, `Bruteforce`, and
`Bruteforce DNS`. There were no conflicting matching author labels under this
comparison.

Exact binary floating-point equality matched only 11,764 sample rows; tiny
serialization differences explain at least some non-exact values (for example,
`0.19586871103110381` versus `0.1958687110311038`). Tolerance was specified
before the tolerance-based scan and was applied consistently to the numeric
fields. A match under this criterion is not bit-identical equality.

The timestamp was deliberately excluded: the display timezone and precision
need independent validation. Matching rows by their features is evidence that
the two tabular outputs correspond closely, not independent verification of
the author's ground truth or of packet-to-flow associations. At the time of this comparison the peer's sample
had not been linked to our local capture. The local capture hash
and file provenance are recorded in `datasets/TII-SSRC-23/PCAP_PROVENANCE.md`.
A subsequent experimental extraction of the local capture closely matched
the reference; see `TII_DNS_EXTRACTOR_AUDIT.md`.

## What remains

1. Validate and freeze a reproducible CICFlowMeter build and configuration;
   independently verify the prototype comparison, flow boundaries and timestamps.
2. Independently review capture identity, clock/timezone, joins and ambiguous
   labels; report unmatched and incorrect associations.
3. Obtain suitable additional captures and defensible labels for all nine
   classes and independent capture groups. One DNS capture cannot support a
   nine-class model or capture-separated testing.
4. Verify and use a common extraction configuration across the study datasets;
   evaluate the held-out and external datasets only under the frozen protocol.

The third-party enrichment code estimates a clock offset from a sample of
packets and resolves some overlapping flow candidates heuristically. Its output
is not a substitute for independent packet-to-flow ground truth.
