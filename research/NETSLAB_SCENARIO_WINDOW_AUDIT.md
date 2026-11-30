# NetsLab XSS capture and paired radio telemetry: timing audit

The [NetsLab author release](https://zenodo.org/records/18923275) describes contemporaneous radio and packet capture from the same testbed. Its `Web.zip` central directory lists `Web/Network_Layer/web_xss.pcap` and `Web/Lower_Layer/web_xss.txt`. The completed PCAP member and the first 123,047 bytes of the partial archive were already present locally. The radio member in that prefix was decompressed for this audit; its length and CRC match the ZIP directory. Its local content SHA-256 is `4fd75a147dc0e9eb2ea8b5f1a5b1ba652231a41eb6ac357c8130fb729a2343e4`. The locally acquired PCAP has SHA-256 `1ab7562e44fd72c80a8850ae9e57512d95b9300f34d474b1a64fe1434ff0ddd5`.

| Observation | Earliest timestamp (UTC) | Latest timestamp (UTC) | Records |
| --- | --- | --- | ---: |
| PCAP | 2025-06-30 11:16:37.477566 | 2025-06-30 11:20:41.317580 | 440,052 |
| Paired radio telemetry | 2025-06-30 11:16:33.281 | 2025-06-30 11:20:37.281 | 245 |

The start times differ by 4.196566 seconds and the end times by 4.036580 seconds. The close overlap is evidence that these two files cover the same *scenario recording window*. It is not evidence that the clocks are precisely synchronized or that the attack ran throughout the window. Neither the names nor this timing identifies which connections or packets were malicious. The radio file describes cell/UE metrics and does not contain connection five-tuples, PCAP record numbers or XSS labels. The publisher's `Network_Dataset.db` schema also has no timestamp or capture identifier, based on inspection of its first 128 KiB; its fields match those already examined in the CSV. The existing [tuple audit](NETSLAB_XSS_TUPLE_AUDIT.md) explains why five-tuples alone are insufficient for many matches.

As an additional reason to inspect the labels, the publisher CSV contains 3,661 rows labeled `attack_category=web`, `attack_type=xss`; 959 have `service=dns` and 1,727 have `proto=udp`. These observations do not prove that individual labels are wrong, but they do not support assigning the XSS label indiscriminately to all captured flows. Explicit connection/packet-level mapping or independently documented attack activity remains necessary.

The ZIP member CRC checks accidental transfer corruption, not publisher authenticity. We have not checked the whole archive against its publisher MD5, and the dataset release header/version ambiguity remains. No model training or performance metric uses this diagnostic.

To reproduce from the project root, with the two locally acquired files present:

```sh
python3 backend/research/audit_netslab_scenario_window.py \
  datasets/NetsLab-5GORAN-IDD-v2/raw/Web.zip.part \
  datasets/NetsLab-5GORAN-IDD-v2/raw/web_xss.pcap \
  --output /private/tmp/netslab_window_audit_new.json
backend/.venv/bin/python -m pytest backend/tests/test_audit_netslab_scenario_window.py -q
```

The machine-readable record is [NETSLAB_SCENARIO_WINDOW_AUDIT.json](NETSLAB_SCENARIO_WINDOW_AUDIT.json).
