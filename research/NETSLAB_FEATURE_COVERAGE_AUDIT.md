# NetsLab XSS PCAP: feature coverage audit

The approved `web_xss.pcap` has 440,052 records and uses Linux cooked v1 link-layer framing. The independent, read-only header inventory in [NETSLAB_SLL_FEATURE_COVERAGE.json](NETSLAB_SLL_FEATURE_COVERAGE.json) separates records into mutually exclusive categories:

| Outer-layer packet category | Records |
| --- | ---: |
| Unfragmented IPv4 TCP | 85,886 |
| Unfragmented IPv4 UDP | 60,269 |
| Other unfragmented IPv4 transports | 292,641 |
| Fragmented IPv4 | 80 |
| Non-IPv4 | 1,176 |

Of the other IPv4 transports, 292,607 are SCTP and 34 are ICMP. Of the unfragmented UDP packets, 57,918 match a GTP-related port and have a header structurally consistent with a GTPv1-U G-PDU. These are overlapping details, not extra packets. A header check does **not** verify the tunnel or parse inner packets.

The earlier Java prototype logs 438,876 records as “valid” after diagnostic SLL-to-Ethernet reframing. That number is not the number of useful or correct TCP/UDP observations: the inventory exposes substantial SCTP and probable tunneling, and the prototype has not been shown to produce correct inner flows. Neither the inventory nor the diagnostic conversion establishes correct features, flow labels, or evidence links. No labels were inferred from this inventory.

Before using these packets for nine-class training, freeze a compatible protocol and tunnel handling policy, validate it against known packet and flow ground truth, and apply it consistently across the approved datasets and both platform inference paths. A lower-coverage study is possible only when it explicitly specifies excluded traffic and demonstrates that enough appropriately labeled examples remain. The audit does not establish whether enough examples remain.

Reproduce the inventory without changing the original capture (the output must not already exist):

```sh
python3 backend/research/audit_sll_feature_coverage.py \
  datasets/NetsLab-5GORAN-IDD-v2/raw/web_xss.pcap \
  --output /private/tmp/netslab-feature-coverage-NEW.json
cd backend
.venv/bin/python -m pytest tests/test_audit_sll_feature_coverage.py -q
```

The source SHA-256 is recorded in the JSON. The counts are structural checks of captured bytes; they are not a network protocol validation or a measurement of extractor correctness.
