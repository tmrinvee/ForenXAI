# Diagnostic: single-packet flows

**Research diagnostic only. Do not use this patch for training, application
inference, operational findings, or as a validated extractor.** It changes the
output schema's behavior without resolving fragments, missing numeric values,
other link types, native-code verification, or platform parity. A choice to
emit these flows and the imputation policy must be specified and validated
before either the patch or its output can be considered for a study.

## Source, patch, and setup

The unmodified Java source is CICFlowMeter commit
`98a5ebad0df579cc8b43eedd3421b3ae87699901`; the exact file
`src/main/java/cic/cs/unb/ca/jnetpcap/FlowGenerator.java` has SHA-256
`c66cb2d4fd97b8f3d0dac74e116e0cf12fe7de99508350222b474d876237e05e`.
The checked-in `single_packet_diagnostic.patch` has SHA-256
`edb97e035b39ad15acceadb3f85edc439b97aebff7a436cfbeae062e5622454a`.
It changes the timeout and command-line end-of-input conditions from
`packetCount() > 1` to `packetCount() > 0`. It does not change other dump
methods, parser logic, feature computations, FIN logic, or the application.

The exploratory run used Java 8 Zulu `8.0.514` on macOS ARM64. Its locally
built CICFlowMeter 4.0 JAR had SHA-256
`a526321eeeadd8e2244a09dc54457b0b314c67dac806e696b8a1e015eecc3c3e`;
the experimental native jNetPcap library had SHA-256
`e104690d259062ac79807a87c325686b7e2d9cebeb3c4e3e4d2ff9e27d67c794`.
The native code had a local flexible-array layout patch and unresolved native
symbols; it has **not** been validated. See `backend/research/CICFLOWMETER_RESEARCH_SETUP.md`
for the exploratory native setup and its restrictions. The patch was applied
to a separate copy and its compiled class preceded the unmodified JAR on the
classpath; the locked candidate and installed applications were not changed.

## Reproducible input and retained results

- `single_packet_timeout.pcap` has two UDP packets sharing a 5-tuple and
  separated by 121 seconds. The command-line flow timeout is 120 seconds.
  Capture SHA-256 is
  `48dac973c22f5ea24d36ea1ba24757e665f6b4cecac292be060cebbb228d9b9e`.
  Recreate it at a *new* path with
  `backend/.venv/bin/python research/extractor_validation/create_single_packet_timeout.py /private/tmp/timeout-fixture.pcap`.
- `single_packet_timeout_original.csv` records zero emitted flows; the
  diagnostic output `single_packet_timeout_diagnostic.csv` records two
  one-packet rows, one on timeout and one at end of input. This establishes
  only behavior for this fixture and runtime.
- `single_packet_diagnostic_edge.csv` records four output rows from
  `edge_cases.pcap`: the two ordinary IPv4 TCP/UDP one-packet flows now
  appear, **and** the first IPv4 fragment becomes a separate UDP one-packet
  flow while the other fragments become a protocol-zero row. IPv6 was
  discarded. This remains unsafe for general PCAP analysis.
- Every emitted single-packet row has six nonfinite fields: `Flow Bytes/s`,
  `Flow Packets/s`, and four `Flow IAT` statistics. For the zero-payload TCP
  packet, `Flow Bytes/s` is NaN; for the UDP packets it is Infinity. The rate
  denominator is zero and the inter-arrival statistics have no observations.
  Replacing these with zero without a documented, train/inference-consistent
  missing-value policy would silently change their meaning.
- On the ordinary two-flow fixture, `single_packet_diagnostic_known.csv` is
  byte-identical to the original prototype CSV on this host, and passes the
  same **18 selected feature checks**. It says nothing about untested output
  columns and is not a Windows parity test.

`backend/.venv/bin/python -m pytest -q backend/tests/test_single_packet_diagnostic.py`
checks the retained diagnostic evidence and expected invalid numbers without
requiring the temporary Java build; the known-flow checks can also be repeated
using `backend/research/validate_known_flow_fixture.py`. These tests inspect
saved outputs and do not independently rerun the extractor.

To reproduce the Java diagnostic, obtain the exact source and build dependencies,
verify the source and native artifacts, copy the source to an isolated writable
location, apply the checked-in patch with `patch -p1`, compile the modified
`FlowGenerator.java` against the CICFlowMeter runtime dependencies, place that
class first on the Java classpath, and run `cic.cs.unb.ca.ifm.Cmd` on each
fixture into new output directories. Do not substitute this candidate for the
pinned common extractor. The earlier output CSVs and source patch are retained
here, so understanding and checking the reported observations does not depend
on the temporary build or JAR being available.

## Actual TII DNS capture: packet accounting

The diagnostic patch was also run on the TII DNS PCAP identified in
`dns_singleton_recovery.json`. The original prototype emitted 22,179 rows
accounting for 53,993 packets. The patched candidate emitted 22,182 rows
accounting for 53,996 packets, equal to the independently counted supported input
records. An exact multiset comparison found **three added single-packet rows and
zero removed or changed original rows**. Both retained output CSVs and their
hashes are named in the JSON. The added rows have the same undefined
zero-duration statistics described above. Matching totals cannot exclude
compensating omissions and duplicates, establish flow membership, or validate
this build.

The research command on the host was:

```sh
JAVA=/private/tmp/forenxai-zulu8-arm64/zulu8.98.0.201-ca-jdk8.0.514-macosx_aarch64/Contents/Home/bin/java
NATIVE=/private/tmp/forenxai-jnetpcap-build/jnetpcap-src-1.4.r1425-1
CLASSES=/private/tmp/forenxai-single-packet-candidate/classes
JARS=/private/tmp/forenxai-cicflowmeter-source/build/install/CICFlowMeter/lib
"$JAVA" -Duser.timezone=UTC -Duser.language=en -Duser.country=US \
  -Djava.library.path="$NATIVE" -cp "$CLASSES:$JARS/*" cic.cs.unb.ca.ifm.Cmd \
  datasets/TII-SSRC-23/pcap/malicious/bruteforce/bruteforce_dns.pcap \
  /path/to/new/output-directory
```

The paths are machine-specific and temporary; rebuild the candidate using the
source, patch, and cautions above before rerunning. Recheck retained input and
output hashes and row differences with:

```sh
backend/.venv/bin/python backend/research/audit_singleton_recovery.py \
  --capture datasets/TII-SSRC-23/pcap/malicious/bruteforce/bruteforce_dns.pcap \
  --original research/extractor_validation/dns_prototype_original.csv \
  --candidate research/extractor_validation/dns_prototype_singleton_patch.csv \
  --output /private/tmp/new-dns-singleton-audit.json
```
