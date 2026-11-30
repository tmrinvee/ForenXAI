# Common CICFlowMeter extractor: research setup

The study protocol requires the same CICFlowMeter version for every capture.
No extractor has yet been validated or frozen for this study. The following is
a candidate and an experimental local prototype, not a validated or frozen
extractor and not a claim that the desktop application uses it.

## Candidate implementation

The original Java [CICFlowMeter repository](https://github.com/ahlashkari/CICFlowMeter)
was inspected at commit `98a5ebad0df579cc8b43eedd3421b3ae87699901`.
The source identifies itself as version 4.0, targets Java 8, uses Gradle 4.2,
and includes jNetPcap 1.4.r1425 native libraries. Its command-line entry point
is `cic.cs.unb.ca.ifm.Cmd`. The exact source revision alone is insufficient to
reproduce a build: dependencies, Java runtime, operating-system image, libpcap,
native libraries, configuration, and the built artifact must also be recorded.

At this revision, `Cmd.java` initializes a 120,000,000-microsecond flow
timeout and a 5,000,000-microsecond activity timeout (120 and 5 seconds),
enables bidirectional flows, and requests IPv4 but not IPv6. `PacketReader`
uses packet timestamps in microseconds for this path. The command takes an
input PCAP path and an **output directory**, not an output CSV filename. The
extractor generates the CSV filename. It also has paths that omit flows with
only one packet. Logs and output must therefore be checked; a zero exit status
alone does not prove extraction is complete.

## Cross-platform constraint

The repository bundles Linux x86-64 `.so` and Windows `.dll` libraries, but no
macOS native jNetPcap binary. On this ARM64 Mac, a Java 8 runtime and jNetPcap were built in a temporary
research workspace and the CLI ran on an approved TII capture. This is a
prototype, not a tested installation or a frozen dependency: native code was
modified to build and includes dynamically resolved symbols. It is not safe to
assume this build is suitable for distribution or arbitrary captures. Details
and an initial comparison are in `research/TII_DNS_EXTRACTOR_AUDIT.md`.
A small comparison with the application's Python Mac extractor found feature
differences; see `research/extractor_parity_sample/README.md`. The two are not
interchangeable without broader feature-level parity testing. Controlled packet
fixtures and an edge-case failure are documented in
`research/extractor_validation/README.md`.

A single pinned Linux/amd64 container is a candidate way to run the same Java
extractor on Mac, Windows, and Linux, including emulation on Apple Silicon. It
would require a working container runtime, a reproducible build or a retained
image, and testing. Pin the source commit and base image by immutable digest;
retain the built image digest, executable and library hashes, Java/libpcap
versions, and exact invocation. Avoid floating tags or rebuilding from changed
dependencies during the study. The original project's third-party licenses
apply. Test memory, throughput and disk use on representative captures before
batch processing.

## Validation before freezing

1. Build a candidate once; record the source commit, artifact and environment
   hashes and all settings. Run it twice on the same small synthetic PCAP and
   compare decoded rows after accounting for any output ordering differences.
2. Manually check flows covering both directions, one-packet flows, timeouts,
   TCP FIN/RST, UDP, fragments, IPv6 and relevant link types. Inspect packet
   counts and feature units and record unsupported or discarded traffic.
3. The candidate source's FIN handling contains repeated `getBwdFINFlags()`
   expressions. Investigate with tests before relying on TCP flow boundaries;
   pin and document any correction as a new version, then regenerate all data.
4. Compare PCAP-derived flows against independently documented labels using
   flow endpoints, protocol, timestamps, direction and timeout rules. Never
   assume a published CSV row order provides a valid label join.
5. Use the same validated artifact and settings for all training, validation,
   test and external-test captures. Preserve input hashes, output hashes,
   extractor logs, dropped-packet counts and label-join audit results.

Some TII-SSRC-23 PCAPs have been obtained; the other required captures and independently verified ground-truth mappings are not yet fully available. Flow similarity can support a tentative label association, but dataset-to-flow ground truth and application compatibility have not been independently validated.
