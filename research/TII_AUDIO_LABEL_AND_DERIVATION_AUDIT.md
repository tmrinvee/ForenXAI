# TII audio capture: candidate label and packet-scope audit

This is a research diagnostic, not a verified training dataset, independent session, or model result.

The original TII audio capture has SHA-256 `eef76f9fc03626c159222d1476597bd47fb22f3b96008d4d5539ea28228d5f7a`. A comparison against the publisher's flow archive found that all 190 rows in the older local prototype flow CSV had a unique candidate counterpart in that archive, using the 82 listed identifiers and feature values, with numeric tolerance 1e-12. All 190 source rows carry the publisher labels `Benign / Audio / Audio`; 130 local rows report TCP, 30 report UDP, and 30 report protocol 0. See [comparison summary](tii_audio_candidate_audit/summary.json) and [candidate pairs](tii_audio_candidate_audit/candidate_pairs_for_review.csv). The comparison excludes timestamps and labels and does not independently prove capture origin, packet-to-flow linkage, or the truth of the publisher labels. In particular, protocol 0 rows are not treated as valid TCP/UDP training examples. The older prototype extractor has known defects, and its rows are not training-ready.

A complete original packet audit counted 749,616 records: 749,313 IPv4 TCP/UDP and 303 non-IPv4 (14 IPv6 and 289 EtherType 0x88a2). There were no detected fragments, truncated records, malformed records, or other IPv4 protocols. To permit a narrowly scoped future extractor diagnostic, an explicit derivative retains only IPv4 TCP/UDP frames, in their original order and with their original PCAP record headers and frame bytes. It does not alter the original. The [derivation manifest](../datasets/TII-SSRC-23/derived/audio_ipv4_tcpudp_research/derivation.json) records source and output hashes and exclusions; its companion packet index maps each retained, one-based derived packet number back to the original. The derivative SHA-256 is `4a6913ed1694062b1318204a553442bf1b6d60fe21b124193d0f173aa4672e69`.

The 303 excluded frames are not represented by this derivative; this is not an analysis of all traffic in the original PCAP. Its presence adds an audio candidate to investigate beyond the older ten-capture inventory, but neither capture independence nor label validity is established, and no train/validation/test assignment follows. Any labels need a fresh linkage review after extraction with a frozen, validated common extractor; the old flow rows cannot simply be transferred to a patched extractor.

Reproduce the derivative with a new output directory:

```sh
.venv/bin/python -m research.derive_ipv4_tcp_udp_capture \
  --capture ../datasets/TII-SSRC-23/pcap/benign/audio/audio.pcap \
  --output /private/tmp/forenxai-audio-derivative
```

Run that command from the `backend` directory. If a derivation fails before `derivation.json` is written, discard its incomplete output directory. The audio match can be reproduced from `backend` with `python -m research.tii_feature_match_audit --local-csv ../datasets/TII-SSRC-23/derived/cicflowmeter_prototype/audio.pcap_Flow.csv --published-zip ../datasets/TII-SSRC-23/data.csv.zip --output /private/tmp/forenxai-audio-match`.

The host-specific research v2 candidate was also run on the derivative. Its [run record](extractor_validation/audio_candidate_v2/result.json) reports 198 flows and a sum of 749,313 forward and backward packets, equal to the retained input count; no malformed or non-TCP/UDP output rows were reported. This is an accounting check, not proof that packets were placed into the correct flows or that all feature values are correct. Because the v2 extraction and input differ from the older prototype, the 190 historical candidate matches above do not automatically label any of the 198 v2 rows. The v2 build is not approved for training.
