# Single-packet missing values: exploratory handling

This is a controlled **synthetic fixture diagnostic**, not a model evaluation
or confirmation that the extractor correctly handles general captures. The
saved report is `single_packet_missingness_diagnostic.json`; the two input CSVs
and their SHA-256 values are identified in that report. The packet construction
and limitations of the experimental single-packet patch are documented in
`SINGLE_PACKET_DIAGNOSTIC.md`.

The unmodified Java extractor dropped the two timeout fixture's one-packet
flows. The diagnostic patch emitted them, but the six selected rate and
inter-arrival fields were nonfinite. As an implementation check, the diagnostic
fits the *existing* nine-class experiment's median imputer and standard scaler
on the two ordinary TCP/UDP fixture rows, freezes those numbers, then applies
them to the two separate timeout fixture rows. All six affected values for
both timeout rows become finite. No held-out values are used in fitting the
medians or scaler. This is a test of handling undefined numbers, not a finding
that those imputed values describe the actual flow.

The training medians for the six fields in this tiny fixture are: flow bytes/s
31.6667; packets/s 13.3333; inter-arrival mean, max and min 100,000; and
inter-arrival standard deviation 0. The six scaled inputs become zero for both
timeout rows because the median and mean happen to coincide in the two-row
training fixture. Thus, for these fields alone, a one-packet flow can look like
a hypothetical flow with ordinary median measurements. An imputed number is
not a measured rate or interval.

One possible later research design would retain explicit indicators for
zero-duration flows, one-packet flows, and per-field missingness. Those
indicators must be defined in a frozen feature schema and used consistently
in model training and inference. Their benefit cannot be claimed without
representative, correctly extracted and independently labeled examples in the
training set and capture-separated evaluation. Here the training fixture has
no one-packet examples, so the demonstration provides no evidence that a
model could learn what those indicators mean. No indicator was added to the
existing training runner or desktop adapter, and existing artifacts must not
be changed to pretend they were trained with it.

Run the report using a **new** output path:

```sh
cd backend
.venv/bin/python -m research.single_packet_missingness_diagnostic \
  --train-fixture ../research/extractor_validation/tcp_udp_java_prototype.csv \
  --heldout-fixture ../research/extractor_validation/single_packet_timeout_diagnostic.csv \
  --output /private/tmp/forenxai-single-packet-missingness.json
.venv/bin/python -m pytest -q tests/test_single_packet_missingness_diagnostic.py tests/test_single_packet_diagnostic.py
```

The packet extractor still misinterprets fragments and lacks verified native
builds, broader feature checks, labeled sample coverage, and cross-platform
parity. Median imputation addresses none of those issues.
