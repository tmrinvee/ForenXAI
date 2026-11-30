# Independent packet-to-flow check: TII DNS capture

This diagnostic strengthens the provenance of a subset of existing TII
candidate labels. It is **not** a nine-class training set, an independent
verification that traffic is an attack, or a validation of the extractor as a
whole. No model was trained from these results.

The TII candidate ledger previously matched rows of the local prototype flow
table with rows in the authors' published table using many flow features.
To bring in a different source of evidence, this audit reads the original
capture independently using Scapy. It checks every packet associated with a
bidirectional IP/port tuple and compares it with the prototype CSV where that
tuple occurs **exactly once** in the CSV and has one candidate publisher row.
It checks the first-packet direction and eight quantities: forward and backward
packet counts, forward and backward UDP payload totals, forward and backward
UDP header totals, flow duration in microseconds, and start timestamp to the
second. The comparison uses a fixed UTC+06:00 clock assumption for the CSV
extractor's formatted timestamps. This clock setting is an explicit assumption,
not a claim about original capture time or its operator.

For `bruteforce_dns.pcap`, the independent audit read **53,996 UDP packets**.
It found **12,958** candidate output rows whose selected fields all agree
with the original packet records. Their one-to-one candidates in the
publisher's table were all labeled `Malicious / Bruteforce / Bruteforce DNS`.
The **9,221 output rows with reused tuples** were excluded: the tuple alone
cannot determine how those packets should be divided into flows. No excluded
row is represented as an error or a confirmed match. Counts and input SHA-256
hashes are recorded in [TII_DNS_PACKET_LINKAGE_AUDIT.json](TII_DNS_PACKET_LINKAGE_AUDIT.json).
The [row-level review CSV](tii_label_review_ledger/PACKET_FIELDS_AGREE_LABEL_UNVERIFIED_dns.csv)
records the local and publisher row references for each agreement. Its
status explicitly leaves the label unverified and its session and split fields
blank. A second [result JSON](TII_DNS_PACKET_LINKAGE_ROWS.json) records that
CSV's hash.

The local prototype CSV and review ledger hashes are checked against the
ledger's recorded capture and CSV hashes before the check. If the capture has
fragments or packet parsing failures whose tuple identity is unknown, this
audit declines to confirm any output row; it also excludes truncated packet
records and refuses unsupported PCAP link types or nanosecond timestamps. It
does not independently check the remaining flow features, the publisher's
original labeling process, whether related captures belong to the same
session, other traffic classes, or other datasets. The ledger remains marked
`UNVERIFIED`, no split is assigned, and the extractor is not yet considered
validated. Agreement on these fields is stronger evidence of packet-to-flow
linkage, not proof of the actual attack class.

Reproduce from the project root with a fresh output path:

```sh
backend/.venv/bin/python backend/research/audit_tii_dns_packet_linkage.py \
  --capture datasets/TII-SSRC-23/pcap/malicious/bruteforce/bruteforce_dns.pcap \
  --flows datasets/TII-SSRC-23/derived/cicflowmeter_prototype/bruteforce_dns.pcap_Flow.csv \
  --ledger research/tii_label_review_ledger/UNVERIFIED_candidate_review_ledger.csv \
  --utc-offset-minutes 360 --output /private/tmp/tii-dns-packet-linkage.json \
  --matching-rows-output /private/tmp/tii-dns-packet-linkage-rows.csv
```

Unit tests use independently constructed PCAPs and check a successful match,
wrong values and clock offset, reused tuples, fragments, and changed input
provenance. Run them from `backend` with `.venv/bin/python -m pytest -q
tests/test_tii_dns_packet_linkage.py`.
