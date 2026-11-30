# Packet-level candidate extractor checks

These are controlled tests of a **research prototype**, not evidence that a
complete common extractor has been validated or is ready for model training.
Both fixtures were run using the experimental macOS ARM64 Java/jNetPcap build
listed in `backend/research/CICFLOWMETER_RESEARCH_SETUP.md`; the modified native
library and cross-platform behavior still require independent validation.

## Two ordinary bidirectional flows

`tcp_udp_known_flows.pcap` has eight Ethernet IPv4 packets with manually
specified transport payloads and timestamps. The independent expectations are:

| Flow | Forward packets / payload bytes | Backward packets / payload bytes | Duration | Forward / backward transport header bytes |
| --- | --- | --- | --- | --- |
| TCP 192.0.2.1:50000 → 198.51.100.10:443 | 2 / 6 | 2 / 3 | 0.3 seconds | 40 / 40 |
| UDP 192.0.2.2:53000 → 198.51.100.53:53 | 2 / 4 | 2 / 6 | 0.3 seconds | 16 / 16 |

The total payload bytes divided by 0.3 seconds give 30 and 33⅓ bytes/s;
packet rate is 4 / 0.3 for both. The prototype CSV satisfied all 18 selected
feature checks in `tcp_udp_validation.json`. To reproduce the check on the
retained outputs, choose a new report path:

```sh
backend/.venv/bin/python backend/research/validate_known_flow_fixture.py \
  --capture research/extractor_validation/tcp_udp_known_flows.pcap \
  --flows research/extractor_validation/tcp_udp_java_prototype.csv \
  --output /private/tmp/forenxai-known-flow-check.json
```

This check covers selected columns only, not the other output features, all
flow boundaries, label joins, or platform parity.

## Edge cases: failed coverage

`edge_cases.pcap` contains six packet records: one ordinary IPv4 UDP packet,
one ordinary IPv4 TCP packet, one IPv6 UDP packet and three IPv4 fragments of
one UDP datagram. `create_edge_fixture.py` shows the packet construction. SHA-256
for the capture is `8c5629c20f122e719d26235665ec1a83e65396dd59043c751784d22c5f0deefe`.
The retained prototype CSV is `edge_cases_java_prototype.csv` (SHA-256
`99ee74de2a93d6d2a4f29f32043a7c802255311807f5dcd042a8bf0b058ac0d0`).

The extractor log said `Total=6,Valid=5,Discarded=1` and `total 2 flows`, but
the output file contains **one data row**. Neither the single-packet TCP nor
single-packet UDP flow appears. The single emitted row has protocol 0, ports 0,
and two forward packets associated with the fragmented IP endpoints. The log's
`Valid` and `total flows` counts therefore cannot be interpreted as verified
usable TCP/UDP coverage. This observation does not establish the cause or
behavior on every capture, and IPv6 and fragments require an explicit policy.

A complete validation must resolve and test single-packet handling, fragments,
IPv6, FIN/RST, timeout boundaries, supported capture link types, source versus
destination direction, all model features, missing values and cross-platform
parity. Known problematic inputs or output rows must not be silently accepted
as correctly extracted traffic. Do not train or claim full coverage on the
basis of these tests alone.
