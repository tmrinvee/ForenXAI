# Combined candidate: limited controlled tests

This is a **research-only, unvalidated** CICFlowMeter candidate. It combines
`../single_packet_diagnostic.patch` and `../tcp_fin_retransmit_diagnostic.patch`
against the CICFlowMeter source commit identified in the diagnostic reports.
It is not installed in the desktop apps and must not be used as a model-ready
extractor. `CICFlowMeter-research-only.jar` and `FlowGenerator.java` preserve the
experiment, not a distributable application. The third-party project's licenses
continue to apply.

The JAR's SHA-256 is
`74694b0902b8c1f0edbbe13a138c592d5dcc01b4c1718ce50c179381920d1856`.
It was made by replacing `FlowGenerator.class` in the existing experimental JAR
with the class built from the retained source; all other classes and runtime
JARs came from the temporary source build. The locally patched macOS ARM64
jNetPcap native library had unresolved dynamic symbols and is not validated.
The retained lock refers to temporary host-specific paths and does not freeze
system libpcap, so it is evidence of this run, not a portable build. The full
runtime must be independently reconstructed and verified to repeat it elsewhere.

Using the stricter common runner, each capture below passed the supported-input
and aggregate packet-count checks. The four synthetic flow outputs are retained
here. The DNS flow output is the byte-identical
`../dns_prototype_singleton_patch.csv`; all run records include input/output and
artifact hashes. `success` means the runner's gates passed, not that feature
values or membership have been fully validated.

| Capture | Input packets | Flows | Output packet total | Additional observed behavior |
| --- | ---: | ---: | ---: | --- |
| Known TCP/UDP fixture | 8 | 2 | 8 | 18 selected feature values passed |
| Reverse FIN first | 6 | 1 | 6 | Both FIN directions in one flow |
| Reverse FIN retransmitted | 7 | 1 | 7 | Three FIN packets counted |
| Two UDP packets separated by timeout | 2 | 2 | 2 | One-packet flows retained; six fields nonfinite per row |
| TII DNS | 53,996 | 22,182 | 53,996 | Three extra one-packet rows relative to original |

Counts alone do not verify whether the correct packet was assigned to each flow;
matching counts can hide compensating mistakes. The strict runner currently
rejects fragments, IPv6, non-TCP/UDP, truncated or malformed packets and
non-Ethernet captures; it therefore cannot process all approved datasets as-is.
The timeout rows require a frozen training-only missing-value strategy.
Retransmissions, RST, reordering, early or incomplete closes, all relevant flow
features, independent labels, native build correctness, and parity with Windows
remain unresolved. Do not train or claim production performance from these
results.

To reproduce, apply both retained patches to a clean copy of the pinned source,
compile `FlowGenerator.java` against that build's exact dependencies, replace
its class in a copied JAR, create a new host lock with
`backend/research/common_cic_extractor.py freeze`, and use the runner for each
fixture. The scripts in the parent directory recreate the synthetic inputs.
Validate the class, all JARs, native binary, runtime, build provenance and
licensing independently; the retained host-specific lock cannot prove source to
binary provenance.
