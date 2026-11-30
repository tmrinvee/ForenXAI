# Budgeted packet-evidence review: research prototype

## Idea and scope

The original project predicts labels for flows but cannot currently prove that a tuple-matched packet belongs to a particular CICFlowMeter flow. This research prototype asks a different question: **given a limited packet-review budget, which identity-verified packet records give candidate references for the greatest total weight of flow findings?** It uses the existing model findings and candidate links, without retraining Random Forest or making an attack classification claim. It is a possible forensic workflow contribution, not a proven new detection model.

`evidence_coverage.py` reads findings already present in the incident timeline. It checks each saved candidate packet's capture SHA-256, packet number and packet-byte digest using `verify_packet_reference`. Only records returning `verified_packet_identity` are eligible for selection. For each step it chooses the eligible packet that adds the largest uncovered flow weight, breaking ties by packet number. It stops at the budget or when no positive gain is possible. The CLI assigns every included finding weight 1, and reports uncovered findings, failed/unavailable references, and flow IDs with truncated candidate lists. It does not assess findings omitted from the incident timeline.

**A candidate edge is a bidirectional tuple match, not proof of packet-to-flow membership.** Verification establishes record identity relative to saved digests only; it does not prove evidence provenance, attack status, causal relation, or the correctness of the flow exporter. Flow findings without selected candidates remain unassessed. Candidate lists are limited by the existing incident service; truncation means the result can optimize only the saved graph. A case with no verified candidates returns no selections and leaves its findings uncovered. The selection counts packets, not the time needed to verify or investigate them. Checking every candidate separately can be slow because verification rereads the capture and recomputes its hash.

## What can be proved

Let the eligible saved candidate packet records be P, findings F, nonnegative weights w_f, and C(p) the findings with saved candidate edges to p. For a chosen packet set S define

    U(S) = sum over findings f of w_f * 1[there is p in S with f in C(p)].

For integer k >= 1, let OPT be the greatest U(S) for at most k eligible packets. The greedy algorithm returns S_g with |S_g| <= k and

    U(S_g) >= (1 - (1 - 1/k)^k) * OPT >= (1 - 1/e) * OPT.

Proof: Let S_i be the greedy selection after i steps. The union of the at most k packets in an optimal solution can add at least OPT - U(S_i) to S_i, because coverage is monotone. Since the sum of individual new-coverage gains is at least the gain of their union, at least one optimal packet adds at least (OPT - U(S_i))/k. Greedy chooses a packet with at least that marginal gain, giving

    OPT - U(S_(i+1)) <= (1 - 1/k) * (OPT - U(S_i)).

Starting from U(empty)=0 and applying the inequality k times proves the bound. If greedy stops early because no positive gain remains, all remaining eligible packets have zero gain and it has reached the objective optimum. k=0 yields the empty set, which is optimal under a zero budget; the displayed fraction is not used in that case.

This is the standard greedy maximum-coverage guarantee applied to the saved candidate graph. It does not bound true packet-flow coverage, number of true attacks found, analyst time, or detector accuracy. It also assumes all eligible packets have equal review cost and that weights are nonnegative. The proof is **not a new mathematical theorem**, and this application does not by itself establish algorithmic novelty.

## Synthetic example and reproducibility

From the repository root, with backend and Scapy available on `PYTHONPATH`:

    python -m research.evidence_coverage backend/research/study/synthetic_pilot/A/analysis.json backend/research/study/synthetic_pilot/A/evidence.pcap OUTPUT.json --budget 2

The output must not already exist. The included `study/synthetic_pilot/A/evidence_coverage_budget2.json` was generated on the existing three-packet synthetic fixture. It selects records 1 and 2 and covers two of three saved flow candidates. Those fixtures have hand-written model labels and synthetic packets; this demonstrates execution, not real detection or investigator benefit. An additional unit-test graph shows greedy avoiding redundant packet selection; it is deliberately constructed and not empirical evidence of superiority.

## Relation to prior work and required validation

Coverage-based forensic inference and provenance-aware detection already exist; see [NIST logic-based network forensics](https://csrc.nist.gov/pubs/conference/2015/01/28/a-logic-based-network-forensics-model-for-evidence/final), [intrusion alert integration for forensic explanation](https://www.sciencedirect.com/science/article/pii/S1566253509000153), and [provenance-aware intrusion detection](https://www.sciencedirect.com/science/article/pii/S0167739X16300188). Thus the specific combination, saved-graph assumptions, costs and evidence identity checks require a systematic novelty review; neither maximum coverage nor evidence provenance is new.

To evaluate the idea: obtain ground-truth packet-to-flow assignments from the flow extractor or controlled captures; audit truncation and incorrect candidate edges; compare greedy against packet-order, highest-score-first, random and exact optimum for small cases at the same packet and time budgets; include packets lacking links and identity failures. Measure actual verified true-link coverage, duplicated effort, wall time, and missed findings across independent cases. Then run the existing counterbalanced investigator study with real participants and prespecified tasks. Until those studies exist, this remains a prototype and cannot support claims of reliable linkage or investigator benefit.
