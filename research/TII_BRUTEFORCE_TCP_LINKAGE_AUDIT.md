# TII brute-force TCP packet-to-flow linkage audit

The FTP, SSH and Telnet captures were checked with the independently implemented [TCP packet-linkage audit](../backend/research/audit_tii_tcp_packet_linkage.py), using the original capture bytes, the older CICFlowMeter prototype output, and the existing publisher-matching candidate ledger. This is **not verification of attack labels**, evidence of independent attack sessions, or validation of the extractor. All candidate rows remain unverified and no split assignment was made.

| Candidate capture | PCAP records | Output TCP rows with a reused tuple, excluded | Unique-tuple candidate rows checked | Selected packet fields agree | Disagree |
| --- | ---: | ---: | ---: | ---: | ---: |
| [FTP](TII_TCP_LINKAGE_BRUTEFORCE_FTP.json) | 49,739 | 749 | 2,736 | 17 | 2,719 |
| [SSH](TII_TCP_LINKAGE_BRUTEFORCE_SSH.json) | 112,188 | 3,952 | 15 | 15 | 0 |
| [Telnet](TII_TCP_LINKAGE_BRUTEFORCE_TELNET.json) | 197,977 | 4,898 | 19 | 19 | 0 |

The tuple-reuse totals refer to output TCP rows, which may include non-candidates, while checks and agreements refer to candidate rows. The agreement counts are not dataset-wide rates. All 2,719 FTP disagreements include forward packet count, forward TCP header length and duration. The audit aggregates packets by bidirectional tuple when an output tuple appears once; additional unseen segments, omitted singleton outputs, timeout handling, or an extractor error could produce disagreement. This test does not establish which explanation applies. In particular, a unique tuple in the output is not proof of a unique connection in the original packets.

For each eligible tuple, the audit compares direction, forward and backward packet counts, TCP payload and header sums, duration and start time to the second. Timestamp interpretation assumes UTC+06:00 without independently established capture-timezone evidence. The detailed JSON records include hashes of the PCAP, flow CSV, ledger and per-row output. The corresponding `PACKET_FIELDS_AGREE_LABEL_UNVERIFIED_bruteforce_*.csv` files are in [the review ledger](tii_label_review_ledger/). A source label attached to an agreeing row remains an unverified publisher label, not independently established ground truth.

The 51 agreeing rows (17 + 15 + 19) therefore improve selected packet-to-candidate traceability only. The high number of reused tuples and FTP discrepancies demonstrate why the remaining rows cannot simply be accepted as packet-linked, and why these outputs cannot be silently transferred to the newer feature-diagnostic extractor. Separate flow-boundary evidence, label and scenario provenance, a common validated extractor, and documented capture/session-disjoint groups are still required.

To reproduce, from the project root, substitute `ftp`, `ssh`, or `telnet` below and choose unused output paths:

```sh
backend/.venv/bin/python backend/research/audit_tii_tcp_packet_linkage.py \
  --capture datasets/TII-SSRC-23/pcap/malicious/bruteforce/bruteforce_ftp.pcap \
  --flows datasets/TII-SSRC-23/derived/cicflowmeter_prototype/bruteforce_ftp.pcap_Flow.csv \
  --ledger research/tii_label_review_ledger/UNVERIFIED_candidate_review_ledger.csv \
  --capture-id bruteforce_ftp --utc-offset-minutes 360 \
  --output /private/tmp/ftp-packet-linkage.json \
  --matching-rows-output /private/tmp/ftp-packet-linkage-rows.csv
cd backend
.venv/bin/python -m pytest -q tests/test_tii_tcp_packet_linkage.py
```
