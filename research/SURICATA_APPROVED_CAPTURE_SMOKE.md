# Rule-free Suricata: approved-capture smoke test

The optional Suricata 8.0.7 adapter was run on this macOS machine on three TII-SSRC-23 captures, in addition to the previous synthetic fixture. It generated its fixed configuration with no rule files and invoked the engine with `--disable-detection`. It reads an internal temporary copy and checks the source and copy hashes. The [run record](SURICATA_APPROVED_CAPTURE_SMOKE.json) contains capture and executable hashes, platform and detailed outputs; the originals remained unchanged.

| Capture | Protocol metadata returned |
| --- | --- |
| background.pcap | 21 flow events |
| text.pcap | 68 TLS and 120 flow events |
| bruteforce_ftp.pcap | 3,470 flow events |

These event counts are **not** signature detections or evidence of the packet labels. This is a small smoke test, not proof of correct parsing for all inputs, complete or equivalent flow definitions, representative performance, or Windows operation. It does not establish verified flow-to-attack associations. The adapter remains disabled by default.

Reproduce from `backend` with an installed Suricata 8.0.7 binary and a **new** output path:

```sh
.venv/bin/python -m research.check_suricata_protocol_captures \
  --executable /absolute/path/to/suricata \
  --capture ../datasets/TII-SSRC-23/pcap/benign/background/background.pcap \
            ../datasets/TII-SSRC-23/pcap/benign/text/text.pcap \
            ../datasets/TII-SSRC-23/pcap/malicious/bruteforce/bruteforce_ftp.pcap \
  --output /private/tmp/forenxai-suricata-approved-smoke.json
```
