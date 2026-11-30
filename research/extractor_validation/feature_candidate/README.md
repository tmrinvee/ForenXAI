# Feature diagnostic candidate — research only

This experiment extends the earlier [combined candidate](../combined_candidate/README.md). It is **not a validated training or desktop extractor**. A small source patch fixes selected discrepancies against explicitly specified mathematical interpretations of its feature names. CICFlowMeter versions can have different conventions; using these corrections changes the feature definitions and must be reviewed and frozen before any training or matching to published features.

## Findings and corrections

The earlier combined candidate counted the first packet twice in the overall payload-length sample, failed to count the first forward data packet, computed the backward/forward packet ratio using integer division, and did not update directional PSH/URG counts on later packets in bidirectional flows. These behaviors follow from the prototype's `BasicFlow.java` and are demonstrated for selected cases below. The directional flag interpretation used here is the number of packets in that direction with the flag set. Other definitions must be considered when comparing with published CSVs.

| Fixture | Independently specified packets | Selected example | Earlier result | Diagnostic v2 |
| --- | --- | ---: | ---: | ---: |
| TCP | Four packets; payload lengths 4, 3, 2, 0 | Mean 9/4 = 2.25 | 2.6 | 2.25 |
| UDP | Four packets; payload lengths 3, 2, 1, 4 | Mean 10/4 = 2.5 | 2.6 | 2.5 |
| TCP | One backward packet has PSH | Backward PSH count 1 | 0 | 1 |
| Asymmetric UDP | Two forward packets, one backward | Down/up ratio 1/2 | 0 | 0.5 |

`backend/research/validate_feature_diagnostic.py` checks 19 mathematical expectations over these fixtures, including sample variance (denominator n−1), sample standard deviation, overall payload mean, payload sum divided by packet count, forward data packet count, direction ratio and one reverse PSH count. Input fixture hashes are enforced. The earlier combined candidate passed **2/19**, diagnostic v1 passed **18/19** and diagnostic v2 passed **19/19**. The separate pre-existing selected flow checks also pass **18/18** on v2. Results and CSV SHA-256 values are saved in `original-validation.json`, `corrected-validation.json`, `v2-validation.json`, and `known-v2-previous-checks.json`. The fixture PCAPs contain synthetic packets, not labeled research traffic.

Diagnostic v2 was also run on earlier half-close, FIN-retransmit and UDP-timeout fixtures. These produced respectively one flow with six packets, one with seven, and two one-packet flows. This count test is a regression check, not proof of exact membership or correct handling of all TCP closes. The singleton rows still contain nonfinite features.

## Build and provenance

`feature_diagnostic.patch` applies to the original pinned CICFlowMeter `BasicFlow.java`. The retained v2 JAR, SHA-256 `a87a5176ae3e51b394dd5ec5ea47c4923e4c69ac4255e78f6a51d15dce7043b0`, starts from the combined JAR with its earlier FlowGenerator single-packet and FIN changes, with only the compiled patched `BasicFlow.class` replaced. It is a research artifact, not a distributable or a verified source-to-binary build; third-party licenses continue to apply. The temporary host-specific lock and run records capture the hashes observed on this machine. Native jNetPcap was locally patched and has unresolved symbols; the lock references temporary paths and cannot establish portable build or system-libpcap parity. The older `host_specific_lock.json` was for v1 and points to a JAR subsequently replaced with v2, so it is historical evidence only and should not be reused.

To rebuild the diagnostic, apply both FlowGenerator patches listed in the combined candidate README and this BasicFlow patch to a clean pinned source tree, compile with the same dependencies, and use a new lock. Recreate the asymmetric fixture with `create_asymmetric_fixture.py`; its SHA-256 is `bae826dcd92f9b007c3f5f0a460836e96e3e0e8fdfa9d4ddbbdbc349a2ace6b4`. Run the checker with a fresh output path:

```sh
backend/.venv/bin/python backend/research/validate_feature_diagnostic.py \
  --known research/extractor_validation/feature_candidate/known-v2.csv \
  --asymmetric research/extractor_validation/feature_candidate/asymmetric-v2.csv \
  --output /private/tmp/forenxai-feature-check.json
backend/.venv/bin/python -m pytest -q backend/tests/test_extractor_feature_diagnostic.py
```

The common runner rejects IPv4 fragments, non-Ethernet captures, IPv6 and other protocols; it does not reassemble or decode them. Most features, out-of-order timestamps, timeouts, bulk and subflow handling, varied flags, source-to-binary provenance, missing-value treatment, approved dataset coverage and Windows parity are not validated. **The existing TII candidate labels were associated using different prototype feature values. They cannot be assumed to transfer to this candidate**; re-establish and review flow-to-source-label links independently. Neither this diagnostic nor the prior feature matches demonstrate a training-ready dataset or reliable real-world performance.
