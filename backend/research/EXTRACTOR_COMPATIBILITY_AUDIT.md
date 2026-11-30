# Extractor compatibility audit

## Conclusion

The project has two distinct extractor implementations. Windows calls an externally configured Java CICFlowMeter via jNetPcap; macOS calls a locally patched Python project (`pycicflowmeter` 0.1.0, upstream revision `4432a32e05491c110f78fe80a59ab733b145d2cb`). The Python project describes itself as compatible with CICFlowMeter, but it is **not the Java CICFlowMeter implementation**. Running that Python code on both platforms would be one common Python implementation, not the same Java CICFlowMeter version requested in the protocol. This audit does not substitute one for the other or freeze either for the six-dataset study.

The Windows extractor's installed source commit, Java dependencies, native library versions and actual configuration have not been verified here. The study requires one identified Java CICFlowMeter build and settings for all six PCAP datasets. A single documented extraction environment could process all the datasets offline; the desktop Mac and Windows extractors would still need an explicit compatibility evaluation before its findings could be attributed to the study model. Moving Python code to Windows alone would not establish compatibility.

## Concrete implementation differences and risks

- Local `backend/app/vendor/pycicflowmeter/flow.py` calculates directional packet-length standard deviation with `statistics.pstdev` (population denominator). The [Java reference source](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java) uses Apache `SummaryStatistics` for directional packet lengths; the [Apache documentation](https://commons.apache.org/proper/commons-math/javadocs/api-3.6.1/org/apache/commons/math3/stat/descriptive/SummaryStatistics.html) defines its default variance as bias-corrected sample variance. A synthetic 2-, 4- and 6-byte forward UDP sequence in the Python extractor produces population standard deviation approximately 1.633; the sample standard deviation of those same values is 2.0. This is a source-level comparison with the upstream Java reference, **not** a test against the unknown installed Windows build.
- The same Java reference uses integer division before casting in `getDownUpRatio`, whereas the Python code uses true division. For a flow with one backward and two forward packets, the source expressions produce 0 and 0.5 respectively. Other differences may exist, and matching header names is not proof of matching numerical meaning.
- The Python wrapper passes only outer-network TCP/UDP packets and explicitly skips IP fragments and non-TCP/UDP packets. It records skip counts in metadata. Flow timeouts, direction rules, payload lengths, active/idle times, flags, zero-duration rates, IPv6 and captured-length handling need comparison on representative fixtures.
- The Python extractor holds per-flow packet/payload lists, so memory must be measured on realistic captures. A 1,000-packet constant exists, but a source search found no use of it for limiting these lists. Do not assume it bounds memory.
- Source versions, Scapy, OS, dependency builds, floating-point formatting, packet link types and capture time precision can affect reproducibility; a real Windows test and cross-platform output comparison remain needed. The current Mac path also depends on the installed model manifest's feature order, so it is not yet an independent research extraction CLI.

## Timestamp fix and synthetic smoke check

Before the local fix, the wrapper passed a Scapy IP sublayer to the analyzer without copying the frame timestamp. In testing, the sublayer could carry the time it was decoded, so identical input produced different apparent timestamps. The wrapper now copies the outer frame timestamp before analysis and formats the resulting integer microseconds without using a floating-point Unix timestamp. Previously generated Mac flow CSVs and timing-derived predictions should not be assumed correct; reprocess relevant PCAPs after deploying the fix.

`backend/tests/test_mac_flowmeter.py` checks synthetic PCAP and PCAPNG reading, bidirectional flows, exclusions, repeat processing of one capture, and nanosecond-PCAP timestamp behavior. The analyzer currently converts packet times to integer **microseconds**, truncating sub-microsecond precision: a synthetic timestamp of `1700000000.123456789` becomes `2023-11-14T22:13:20.123456+00:00`. This is a deliberately documented loss of precision, not nanosecond extraction. Five tests passed locally on macOS using `PYTHONPATH=backend backend/.venv/bin/python -m pytest backend/tests/test_mac_flowmeter.py -q`. They test small synthetic captures only, not ground-truth association, model performance, Java equivalence, or Windows behavior.

Before using any extractor for research, preserve source and dependency hashes, version and native runtime, explicit timeout/direction/precision settings, exact commands, PCAP hashes and output hashes. Validate packet counts and flow membership and compare each feature against manually checked fixtures, across target OS environments if used. Verify independent label mappings and report dropped packets; do not tune using HIKARI or Unraveled external test labels.

## Initial real-capture smoke check

On the author-published TII-SSRC-23 `background.pcap` (SHA-256
`600d1feb2326317e4ad20ae04809ccc5ab0a2fafbaaec09e54366c93d7aaa391`),
the corrected Python extractor returned identical tables over two runs: 14
flows from 19 processed TCP/UDP packets, with 298 non-TCP/UDP packets skipped
and no fragmented packets counted, out of 317 total. The extractor also logged
large capture-time gaps. This is a repeatability and packet-accounting check,
not class-ground-truth validation, representativeness, Java equivalence, or
proof that the model's features are correct. The temporary generated tables
were not used for model training or scoring.

## Repeatability and future parity tool

`compare_extractor_outputs.py` compares two existing CSVs by explicitly
specified identity columns and numerical feature columns. It records file
hashes, unmatched identities, non-finite values, differences, and tolerances;
duplicate identities or conflicting duplicate columns cause refusal. It does
not automatically equate Java and Python headers or direction conventions.
First establish and document how rows and units correspond; identical identity
fields cannot prove that flows contain the same packets. Use small manually
checked fixtures with both directions and flow timeouts, and audit all relevant
features. An equality result only covers that fixture and is not proof of
equivalence across captures, systems, or model-training data.

On 28 November 2026, the patched Mac Python extractor processed the synthetic
`FORENXAI-test-capture.pcap` twice; the tool matched 10 flows and all 74
installed model features across those two runs. This demonstrates only
repeatability of the same implementation on this small synthetic capture; it
does not compare against Java, Windows, or any labeled attack dataset. The
Java build remains unavailable on this machine due to missing Java/container
runtime and a suitable native jNetPcap library.

Example after independently mapping two CSVs to the same documented schema:

```sh
backend/.venv/bin/python backend/research/compare_extractor_outputs.py left.csv right.csv \
  --key 'Src IP' --key 'Src Port' --key 'Dst IP' --key 'Dst Port' \
  --key Protocol --key Timestamp --feature 'Flow Duration' \
  --feature 'Total Fwd Packet' --output comparison.json
```

Add each required feature explicitly. A result with missing rows, invalid
numbers, or differences exits nonzero. The tool refuses overwriting the
output; it never changes the source CSVs.
