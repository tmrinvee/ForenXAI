# Experimental CICFlowMeter comparison for one TII capture

This is a data preparation diagnostic, not a model training result or a
validation of classification accuracy. No production extractor has been
frozen and this experiment must not be interpreted as proof of feature parity
with the application or with all capture formats.

## Local prototype

The input was the author-published TII-SSRC-23 DNS capture, with SHA-256
`7c2610a003d1fb10a3e385e667b31c6dad5994951fa7bd6390eacf49307cf614`.
See `datasets/TII-SSRC-23/PCAP_PROVENANCE.md` for acquisition details.

An isolated CLI was built from the original Java CICFlowMeter source at commit
`98a5ebad0df579cc8b43eedd3421b3ae87699901` and Azul Zulu OpenJDK 8u514
ARM64. The downloaded JDK tarball SHA-256 was
`792935f732653f5c4fd4cdc68e3ade65cb1fa1fda6b6769fc5dd8098b330b298`.
CICFlowMeter identifies itself as version 4.0. The resulting application JAR
SHA-256 was `a526321eeeadd8e2244a09dc54457b0b314c67dac806e696b8a1e015eecc3c3e`.
Gradle was configured to use the project's bundled jNetPcap JAR.

The repository did not provide an ARM macOS jNetPcap native library. A
**prototype** library was compiled from its included jNetPcap 1.4.r1425
source, using generated JNI headers and the system libpcap. To get it to
compile with clang, `header_t pkt_headers[]` in `packet_jscanner.h` was changed
to `header_t pkt_headers[0]`. This change is layout-sensitive and has not
been validated for general safety. The native library was linked allowing
unresolved symbols, so some code paths can fail at runtime. Its SHA-256 was
`e104690d259062ac79807a87c325686b7e2d9cebeb3c4e3e4d2ff9e27d67c794`.
The temporary build and dependencies are not a reproducible frozen artifact.
Do not deploy this build or use it for the final study without a reproducible
build, dependency review, packet-coverage checks and independent validation.

The command used was `java -Djava.library.path=<prototype-native-dir> -cp
<build/install/CICFlowMeter/lib/*> cic.cs.unb.ca.ifm.Cmd <input.pcap>
<output-directory>`. It ran successfully on this input. CICFlowMeter's CLI
uses 120-second flow timeout, 5-second activity timeout, bidirectional IPv4
flows; it can omit one-packet flows. A successful exit is not a packet coverage
check.

## Comparison

The local output contained 22,179 rows and 84 columns, with SHA-256
`c34364d1f579be7f336115d9b109592bcda191dc23ef17f83336ffa7afbd76ab`.
The third-party Windows-generated reference described in
`TII_DNS_LABEL_AUDIT.md` had the same ordered headers and row count. When
compared row by row after parsing as data, all 1,818,678 cells in the 82
columns other than timestamp and label were exactly equal. The comparison and
hashes can be reproduced with `compare_cicflowmeter_outputs.py`; its output is
`TII_DNS_EXTRACTOR_COMPARISON.json`. Both tables say `NeedManualLabel`; they do
not directly contain verified class labels.

All reference timestamps were exactly 5,400 seconds later than the local
ones. This difference is consistent with different display time zones but has
not been independently established; timestamps must not be used for a join
until source time and zone are established. The capture's first raw packet
timestamp is 101328.132085 seconds from Unix epoch (verified with tcpdump), so
1970 dates are present in this capture's clock and must not be presented as
real incident dates without investigation.

The earlier audit found unique approximate feature matches between this
reference output and rows of the author's labeled CSV; all matched rows had
the author's DNS brute-force labels. Combined with the present comparison,
this is evidence for a **candidate association**, not independent verification
of every packet/flow or ground-truth class. It covers only one capture and
cannot establish the validity of the remaining eight intended classes, fair
evaluation, app compatibility, or model performance.

## Direct comparison with the author's labeled table

A subsequent streaming scan directly compared the local output against all
8,656,767 rows of the author's published CSV with the diagnostic described in
`backend/research/TII_FEATURE_MATCH_AUDIT.md`. Every local DNS row had exactly
one feature-similar candidate, and each candidate matched exactly one local
row: 22,179 unique matches, zero ambiguous and zero unmatched. This comparison
excludes timestamps and uses a numeric tolerance of 1e-12; the saved summary
is `TII_DNS_LOCAL_LABEL_COMPARISON.json`. The earlier independent scan of the
same author's rows found the DNS brute-force labels. This establishes neither
independent ground truth nor suitability of the prototype for other captures.
