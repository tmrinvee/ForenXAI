# TII reconnaissance sample: independent packet-linkage attempt

This packet audit found a serious limitation in the current capture; it did **not** verify reconnaissance labels or create training rows. The source is the author-provided information-gathering PCAP. The prior audit matched a systematic sample of 10,384 local flow rows against the authors' table, with published subtype `Information Gathering`, but those associations are unverified.

The [preparation record](tii_information_packet_linkage/preparation.json) reconstructs the identical sample from the full 1,038,393-row local flow CSV and checks the sample hash against the prior matching audit. All sampled rows are TCP. It checks whether each sampled five-tuple occurs only once **in the complete output**, not merely in the sample. It excludes **6,015** sampled rows that reuse a tuple, leaving **4,369** for potential packet comparison. The resulting review ledger retains the original flow CSV row, the publisher row, the full input hashes in the preparation record, and an `UNVERIFIED` status with empty session and split.

The independent packet reader processed 3,959,267 records, including **1,448,365 fragmented TCP packets**. Every one of the 4,369 candidate tuples shares its IP address pair with fragmented TCP packets, which cannot safely be attributed to particular ports without additional fragment handling and validation. All 4,369 were therefore excluded and **zero packet-field agreements are asserted**. Full counters and hashes appear in [packet_audit.json](tii_information_packet_linkage/packet_audit.json). This does not prove the candidate labels or fields wrong; it means this audit cannot establish packet linkage for them. The selected IP-pair exclusion is deliberately conservative, because it does not assume fragments are unrelated solely from absent transport ports.

No conclusion is made about the 1,028,009 unsampled flow rows. These observations do not validate the extractor, original ground truth, capture sessions, or a model; a suitable independently checked reassembly/flow-boundary policy, labels, and capture-separated data are still needed.

Reproduce from the project root with fresh paths:

```sh
backend/.venv/bin/python backend/research/prepare_tii_information_tcp_linkage.py \
  --capture datasets/TII-SSRC-23/pcap/malicious/information-gathering/information_gathering.pcap \
  --full-flows datasets/TII-SSRC-23/derived/cicflowmeter_prototype/information_gathering.pcap_Flow.csv \
  --pairs research/tii_information_sample_audit/candidate_pairs_for_review.csv \
  --summary research/tii_information_sample_audit/summary.json \
  --manifest datasets/TII-SSRC-23/derived/cicflowmeter_prototype/manifest.json \
  --output-dir /private/tmp/tii-information-prepare
backend/.venv/bin/python backend/research/audit_tii_tcp_packet_linkage.py \
  --capture datasets/TII-SSRC-23/pcap/malicious/information-gathering/information_gathering.pcap \
  --flows /private/tmp/tii-information-prepare/unique_sample_tcp_flows.csv \
  --ledger /private/tmp/tii-information-prepare/UNVERIFIED_sample_ledger.csv \
  --capture-id information_gathering --utc-offset-minutes 360 \
  --output /private/tmp/tii-information-packet-audit.json \
  --matching-rows-output /private/tmp/tii-information-packet-rows.csv
backend/.venv/bin/python -m pytest -q backend/tests/test_tii_tcp_packet_linkage.py backend/tests/test_tii_information_tcp_linkage.py
```
