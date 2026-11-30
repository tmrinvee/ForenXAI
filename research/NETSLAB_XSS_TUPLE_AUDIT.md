# NetsLab web-XSS source-label association audit

This is a data-quality diagnostic, not a model experiment or a demonstration of
accuracy. The input is the author's published `Network_Dataset.csv`, not a
flow table regenerated from PCAP. It cannot be substituted for the required
common-extractor features.

The local file has SHA-256
`656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9`.
Its MD5 `68d0a0c964a1134aca5bd1a287170315` agrees with the value in the
[publisher's record](https://zenodo.org/records/18923275). A matching hash
checks transfer integrity, not the correctness of the publisher's labels.
The record describes a newer dataset version while its release header says v1;
the precise version still needs confirmation.

The file has 1,723,817 data rows. Its supplied fields do not include a
timestamp or capture ID. Among 3,661 rows carrying publisher labels
`attack_category=web, attack_type=xss`, there are 2,433 distinct directed
source-IP/source-port/destination-IP/destination-port/protocol tuples.
Across the entire file:

* 939 of those tuples occur on more than one row.
* 832 of those tuples occur with more than one publisher label. They contain
  1,548 of the XSS-labeled rows.
* All occurrences of the XSS-associated tuples together account for 19,385
  source rows across labels.

Thus, attaching source labels to re-extracted flows by five-tuple alone would
be ambiguous for many candidate rows. Even a tuple seen with just one label
does not prove it refers to a particular PCAP flow. The dataset's scenario
filenames likewise do not independently label every flow. A defensible mapping
requires additional source metadata or independent validation of packet/flow
identity and labels. Preserve conflicts and exclusions explicitly.

Reproduce from the project root:

```sh
python3 backend/research/audit_netslab_tuple_collisions.py \
  datasets/NetsLab-5GORAN-IDD-v2/Network_Dataset.csv \
  --category web --attack-type xss \
  --output /private/tmp/netslab_xss_tuple_audit.json
```

The saved [machine-readable result](NETSLAB_XSS_TUPLE_AUDIT.json) contains
the source hash, fields, counts and limitations. The script groups directed
five-tuples, without inferring that its source labels are ground truth. It
does not inspect PCAPs and does not create training data.

## Capture structure and prototype extractor behavior

The targeted source PCAP member was fetched and checked as described in
`datasets/NetsLab-5GORAN-IDD-v2/raw/README.md`. Its local SHA-256 is
`1ab7562e44fd72c80a8850ae9e57512d95b9300f34d474b1a64fe1434ff0ddd5`.
A separate structural PCAP scan found 440,052 packet records with Linux
cooked v1 (DLT 113) link headers. Outer IPv4 protocol numbers were 132/SCTP:
292,607, 6/TCP: 85,886, 17/UDP: 60,349, and 1/ICMP: 34. It found 80
fragmented IPv4 records and 1,176 records with non-IPv4 outer EtherTypes.
These numbers do not classify traffic, analyze encapsulated protocols or
establish which packets a specific extractor ought to handle. The raw counts,
source hash and method are in [NETSLAB_XSS_PACKET_AUDIT.json](NETSLAB_XSS_PACKET_AUDIT.json).
Reproduce with `python3 backend/research/audit_linux_sll_capture.py
datasets/NetsLab-5GORAN-IDD-v2/raw/web_xss.pcap --output
/private/tmp/netslab_xss_packet_audit.json`.

The experimental Java CICFlowMeter build described in
[TII_DNS_EXTRACTOR_AUDIT.md](TII_DNS_EXTRACTOR_AUDIT.md) was run against this
capture. Despite exit status zero, its own counters reported 440,052 total,
10,674 valid, and 429,378 discarded packets. Its output contained 87 rows and
SHA-256 `3848c86633310887d009a735e8a17d3044895543230b31b40ff28a5e98cf83b7`;
the output is provisional, unlabeled and excluded from training. This
capture-specific self-report is not an independently measured general error
rate. Many frames have protocols outside TCP/UDP and may require a documented
exclusion policy. Some UDP observed with tcpdump uses GTP port 2152, so
tunnel interpretation also warrants study.

In the source revision used, `PacketReader.nextPacket` invokes
`packet.scan(Ethernet.ID)` even though this capture uses Linux cooked v1.
That hard-coded link type is a plausible source of misinterpretation, not a
completed proof of the cause or an estimate of affected packets. Any fix needs
independent packet-level and feature-level checks and re-extraction under a
frozen configuration across all datasets before use in the study.
