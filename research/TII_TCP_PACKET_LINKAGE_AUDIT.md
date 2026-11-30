# Independent TCP packet-to-flow checks for TII DoS and DDoS

This is a provenance diagnostic, not verified attack ground truth, a train/test split, a model performance result, or validation of CICFlowMeter. We compared the original packets with candidate rows already linked to the TII authors' labeled CSV by the existing review ledger. The executable audit is [audit_tii_tcp_packet_linkage.py](../backend/research/audit_tii_tcp_packet_linkage.py); results and SHA-256 hashes are in the linked JSON records below.

| Capture and publisher subtype | Packet records | TCP output rows with a reused tuple, excluded | Unique candidate rows checked | Packet fields agree | Disagree |
| --- | ---: | ---: | ---: | ---: | ---: |
| [HTTP DoS](TII_TCP_LINKAGE_HTTP_DOS.json) | 455,696 | 83,612 | 539 | 419 | 120 |
| [Mirai DDoS SYN](TII_TCP_LINKAGE_MIRAI_SYN.json) | 45,750 | 4,563 | 9,599 | 8,278 | 1,321 |
| [Mirai DDoS ACK](TII_TCP_LINKAGE_MIRAI_ACK.json) | 18,059 | 6 | 3,756 | 3,750 | 6 |

These are row counts within the selected subsets, not an error rate for the dataset or all extractor features. Some output rows are non-TCP or not publisher candidates and do not appear in the table. Every agreeing row carries its associated subtype in the publisher CSV and has a traceable row reference in the corresponding `research/tii_label_review_ledger/PACKET_FIELDS_AGREE_LABEL_UNVERIFIED_*.csv` file. All such rows remain explicitly **unverified**, with no session or split assignment.

For TCP packets, the independent parser reads Ethernet and IPv4/TCP header fields directly from PCAP records. For each bidirectional tuple occurring exactly once in the flow CSV, it checks the first-packet direction, forward/backward counts, forward/backward TCP payload sums, forward/backward TCP header sums, duration, and start timestamp to the second. CSV timestamps are interpreted with an explicitly assumed UTC+06:00; no independent capture timezone evidence has been established. It checks ledger capture/CSV hashes before matching. Reused tuples are excluded because a five-tuple alone cannot identify the flow boundaries. An IP address pair containing a fragmented TCP packet is excluded, since ports in subsequent fragments cannot be assigned safely. A capture containing unassignable truncated, malformed or tagged packets cannot yield agreeing rows in this audit. A mismatch can reflect flow segmentation, omitted single-packet flows, timestamp assumptions or an actual feature disagreement; this check alone cannot determine which.

A packet-field agreement only strengthens packet-to-publisher-row linkage. It does **not** independently prove the publisher's label, ensure that the local and source extractions used identical settings, establish independent scenario sessions, validate every flow feature, or justify training. In particular, the high exclusion rate for HTTP DoS means this diagnostic cannot validate most of its candidate rows. These captures are also not evidence of separate train, validation and test sessions.

Reproduce any row of the table from project root, using new output paths. For example:

```sh
backend/.venv/bin/python backend/research/audit_tii_tcp_packet_linkage.py \
  --capture datasets/TII-SSRC-23/pcap/malicious/dos/http_dos.pcap \
  --flows datasets/TII-SSRC-23/derived/cicflowmeter_prototype/http_dos.pcap_Flow.csv \
  --ledger research/tii_label_review_ledger/UNVERIFIED_candidate_review_ledger.csv \
  --capture-id http_dos --utc-offset-minutes 360 \
  --output /private/tmp/http-dos-packet-linkage.json \
  --matching-rows-output /private/tmp/http-dos-packet-linkage-rows.csv
backend/.venv/bin/python -m pytest -q backend/tests/test_tii_tcp_packet_linkage.py
```
