# Common research extraction runner

`common_cic_extractor.py` lets a study process captures with one identified
Java CICFlowMeter installation and records enough evidence to detect changes to
that installation during an extraction. It does **not** establish that the
extractor calculates correct features, correctly handles all packets, or
produces equivalent output on different hosts. This is research tooling and is
not wired into either desktop app.

The intended common implementation is CICFlowMeter 4.0 at source revision
`98a5ebad0df579cc8b43eedd3421b3ae87699901`. The lock stores this as a
**provenance claim**: it does not prove that a given JAR was built from that
source. Retain build logs, dependency versions, licenses, source archive,
patches and the complete runtime outside the lock. Do not build or freeze a
new installation separately for each OS and assume feature equivalence.
Until an immutable, independently validated cross-platform container is
available, use a single controlled host and transfer captures and outputs with
hash verification. The runner records and enforces that host's OS, release and
architecture. This limits portability intentionally.

## Lock and run

The runner requires Python 3.9 or newer, a complete Java 8 runtime directory,
a directory containing `CICFlowMeter-4.0.jar`, `jnetpcap.jar`, and all other
required JARs, and the jNetPcap native library. Installation and validation are
separate work. Use the full path to each on the host:

```sh
python3 backend/research/common_cic_extractor.py freeze \
  --jre /path/to/jre --jars /path/to/CICFlowMeter/lib \
  --native /path/to/libjnetpcap.dylib \
  --build-notes 'Exact source archives, dependency builds, patches and environment record' \
  --lock /path/to/candidate.lock.json

python3 backend/research/common_cic_extractor.py run \
  --lock /path/to/candidate.lock.json --capture /path/to/capture.pcap \
  --output /path/to/new-extraction-run --timeout 3600
```

Linux expects `libjnetpcap.so`; Windows expects `jnetpcap.dll`. A lock has
absolute paths and is specific to one host. It must be created once after
independent installation verification, then kept unchanged for all study
captures. Paths outside the lock are not copied by this tool. The `freeze`
operation creates a new file and refuses to overwrite it; `run` creates a new
output directory and refuses to overwrite it. Every file and symlink in the
JRE and JAR directory is hashed or recorded, as is the chosen native library.
Changing, adding, or deleting any such file causes refusal. The tool also
checks files after execution and saves the input, output, lock and runner
SHA-256 values, execution environment identity, command, logs and timestamps.
The native library and JRE can depend on other host libraries, such as system
libpcap, that the tool does not inventory. A lock is therefore **not** a
complete reproducible image or a guarantee against concurrent modification.
Retain and verify the host or an immutable VM/container to address this gap.
Never use a source commit string in the lock as proof of binary provenance.

The runner sets UTC and English/US Java locale and clears inherited Java and
native-library override environment variables. It accepts classic Ethernet
PCAP with microsecond timestamps; PCAPNG, nanosecond PCAP, and other link types
are refused pending validation. It rejects records with captured length below
original length, malformed packet headers, IPv4 fragments, IPv4 packets other
than TCP/UDP, and all non-IPv4 traffic, including IPv6. These are deliberately
strict refusals, not filtering: no output is produced in those cases. The
preflight performs an initial classification of Ethernet and IPv4 headers; it
does not prove that the extractor included those packets in flows or that VLAN
and unusual headers were handled correctly. It does not assign labels. Report all unsupported or
skipped traffic, and verify flow membership independently before using outputs
for training. `success: true` records a clean invocation and structurally
plausible CSV only, and requires every CSV row to identify TCP (6) or UDP
(17). Rows with protocol 0, other protocols, or malformed fields cause the run
to fail; they are preserved for diagnosis. The runner also sums the forward and backward packet counts across all output
flows and requires that sum to equal the independently counted supported input
packets. A mismatch or malformed packet count causes failure. Equal totals are
only a necessary accounting check: duplicated and omitted packets can cancel,
and packet-to-flow membership is not proven. Passing these checks is not
model-input or feature correctness validation.

## Packet coverage check on the TII DNS capture

After adding an independent input-versus-output packet-count gate, a fresh run
on the same TII DNS capture counted 53,996 supported IPv4 TCP/UDP packet
records but only 53,993 packets summed across the resulting flows. The updated
runner rejects this output (`success: false`); see
`research/extractor_validation/common_runner_audit/dns_packet_coverage_failure.json`.
The aggregate difference of three does not by itself identify which packets
were missed or exclude compensating errors. Earlier repeatability records were
made with the earlier runner and **must not be read as a current coverage pass**.
The single-packet omission is a known candidate explanation, not yet an
independent packet-to-flow proof for each discrepancy.

## Actual repeatability check

A candidate was built temporarily on Apple Silicon using Java 8 and a local
patched jNetPcap native library. It has unresolved dynamic symbols and has not
been validated or approved for distribution. On an author-published TII DNS
capture, two locked runs both returned 22,179 rows and byte-identical output
SHA-256 `8b168737dbf123cb9cac6802efd54f067c26a9e2d4e448e406368e201304e33a`.
The runner's separate header audit counted 53,996 non-fragmented IPv4 TCP/UDP
packet headers and no truncated records in that input. Input hash,
lock inventory and run records are retained under
`research/extractor_validation/common_runner_audit/`. The lock points to a
temporary machine-specific installation and is evidence of those runs, not an
installation package. Identical output on this one capture proves repeatability
on that host under those conditions, not correct feature values, correct
labels, or compatibility with Windows or the Mac desktop extractor.

The candidate omits or cannot correctly process some real data, including
NetsLab Linux cooked captures, and an earlier audit identified Java/Python
feature differences. Finish packet-level fixtures, feature-unit validation,
independent label association, native-library audit, Windows deployment checks,
and application/model feature parity before freezing a study model.

## Edge-case fixture

A hand-constructed six-packet fixture (one single-packet UDP flow, one
single-packet TCP flow, one IPv6 packet, and three IPv4 fragments) exposed a
coverage problem. The candidate Java extractor wrote one output row with
protocol 0 and ports 0; its single-packet flows were not present in that CSV.
The earlier runner flagged the invalid protocol and returned `success: false`;
its record is `research/extractor_validation/common_runner_audit/edge_run_before_strict_policy.json`.
The current runner refuses the input before extraction, because it identifies
three IPv4 fragments and one non-IPv4 packet (see `edge_refusal.txt`).
The tool cannot infer that all single-packet flows have been omitted just from
a CSV. Clean protocol values do not demonstrate complete packet or flow
coverage; independently verify membership before study use.
