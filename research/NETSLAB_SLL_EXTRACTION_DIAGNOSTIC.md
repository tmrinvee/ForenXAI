# NetsLab Linux cooked capture: extraction diagnostic

The approved NetsLab `web_xss.pcap` is Linux cooked v1 (PCAP link type 113), but the candidate Java CICFlowMeter `PacketReader.nextPacket()` scans each record as Ethernet. Direct results from this file are therefore not reliable. The original capture remains unchanged. This diagnostic makes no label, accuracy, model-performance, or forensic-validity claim.

The candidate prototype used source commit `98a5ebad0df579cc8b43eedd3421b3ae87699901` with a modified and unvalidated macOS native library; dependencies and hashes are recorded in the [diagnostic JSON](NETSLAB_SLL_EXTRACTION_DIAGNOSTIC.json). Temporary native build changes and dynamically resolved symbols require separate security, correctness, and parity checks before any study freeze or deployment. See also [research setup](../backend/research/CICFLOWMETER_RESEARCH_SETUP.md).

| Measurement | Original Linux cooked capture | Diagnostic Ethernet framing |
|---|---:|---:|
| PCAP records | 440,052 | 440,052 |
| Extractor logged “valid” | 10,674 | 438,876 |
| Extractor logged “discarded” | 429,378 | 1,176 |
| Output CSV flow rows, excluding header | 87 | 1,071 |

The source contains 438,876 outer IPv4, 1,162 ARP, 8 LLDP and 6 IPv6 records; none was capture-truncated. The diagnostic output contained 733 TCP, 320 UDP, and 18 protocol-zero flow rows. A Java “valid” count only means an IPv4 record produced a `BasicPacketInfo`: unsupported IPv4 transports can receive protocol 0. It does **not** establish correct or complete TCP/UDP parsing, accuracy, or forensic linkage. This capture contains substantial SCTP traffic and GTP tunneling; the prototype does not establish valid SCTP flows or inner GTP session coverage. Fragmentation and segmentation need explicit tests as well.

The conversion substitutes **invented all-zero Ethernet source and destination addresses**, removes Linux cooked metadata, and adjusts recorded packet lengths by two bytes. It preserves each record's timestamp, EtherType and network-layer captured bytes and checks this with a record-bound digest. It preserves neither original Layer 2 information nor proof of direction/interface. It is only a diagnostic derivative; retain the source as evidence. Reframing alone does not establish that output flows or derived statistics are comparable across datasets. No converted captures or output CSVs were retained in the research folder.

To reproduce the framing test into an unused temporary output path:

```sh
python3 backend/research/diagnose_sll_to_ethernet.py \
  datasets/NetsLab-5GORAN-IDD-v2/raw/web_xss.pcap \
  /private/tmp/netslab-web-xss-diagnostic-NEW.pcap
backend/.venv/bin/python -m pytest backend/tests/test_diagnose_sll_to_ethernet.py -q
```

The tool exclusively creates the destination; it refuses truncated packet records, malformed headers, unsupported non-Ethernet-II protocol values, non-SLL files, and overwrites. It hashes the source before and after conversion. The output cannot be used for the study until a standardized, independently validated link-type and tunnel-handling approach is frozen, ground-truth joins are verified, and all captures are regenerated using the agreed configuration.
