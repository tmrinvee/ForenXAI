"""Experimental budgeted selection of verified packet records for flow review.

Coverage refers to candidate references, not confirmed packet-to-flow membership.
"""
import argparse
import json
import math
from collections import defaultdict
from pathlib import Path

from app.services.packet_verification import verify_packet_reference


def select_packets(flows, verified_packets, budget):
    """Greedy weighted maximum coverage, with deterministic packet-number ties.

    Only caller-verified packet IDs are eligible. Unknown candidate IDs and
    unselected flows are returned explicitly; no benign or linkage claim is made.
    """
    if isinstance(budget, bool) or not isinstance(budget, int) or budget < 0:
        raise ValueError('budget must be a nonnegative integer')
    verified = set(verified_packets)
    if any(isinstance(p, bool) or not isinstance(p, int) or p < 1 for p in verified):
        raise ValueError('packet numbers must be positive integers')
    candidates = defaultdict(set); weights = {}; unavailable = {}
    for flow in flows:
        ident = flow.get('flow_id')
        if isinstance(ident, bool) or not isinstance(ident, (str, int)) or ident in weights:
            raise ValueError('flow IDs must be unique strings or integers')
        weight = float(flow.get('weight', 1.0))
        if not math.isfinite(weight) or weight < 0:
            raise ValueError('flow weights must be finite and nonnegative')
        weights[ident] = weight
        refs = flow.get('candidate_packets', [])
        if not isinstance(refs, list) or any(isinstance(p, bool) or not isinstance(p, int) or p < 1 for p in refs):
            raise ValueError('candidate packet IDs must be positive integers')
        unavailable[ident] = sorted(set(refs)-verified)
        for packet in set(refs) & verified:
            candidates[packet].add(ident)
    covered = set(); selected = []
    for _ in range(min(budget, len(candidates))):
        options = [(sum(weights[f] for f in ids-covered), packet)
                   for packet, ids in candidates.items()]
        gain, packet = min(options, key=lambda item: (-item[0], item[1]))
        if gain <= 0:
            break
        newly = candidates.pop(packet)-covered
        covered.update(newly)
        selected.append({'packet_number': packet, 'new_candidate_flow_ids': sorted(newly, key=str),
                         'marginal_weight': gain})
    return {'selected_packets': selected, 'weighted_candidate_coverage': sum(weights[f] for f in covered),
            'covered_candidate_flow_ids': sorted(covered, key=str),
            'uncovered_flow_ids': sorted(set(weights)-covered, key=str),
            'unavailable_candidates': [{'flow_id': f, 'packet_numbers': unavailable[f]} for f in weights if unavailable[f]],
            'budget': budget, 'limitation': 'Candidate-graph coverage only: packet identity verification does not verify packet-to-flow membership or attack labels.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('analysis_json'); parser.add_argument('evidence_pcap'); parser.add_argument('output_json')
    parser.add_argument('--budget', required=True, type=int)
    args = parser.parse_args(); out = Path(args.output_json)
    if out.exists():
        raise FileExistsError('Output already exists')
    analysis = json.loads(Path(args.analysis_json).read_text())
    incidents = analysis.get('incident_analysis') or {}
    events = [event for incident in incidents.get('incidents', []) for event in incident.get('timeline', [])]
    packets = {}
    for packet in analysis.get('packets', []):
        number = packet.get('packet_number')
        if isinstance(number, int) and not isinstance(number, bool):
            if number in packets:
                raise ValueError('Duplicate saved packet number')
            packets[number] = packet
    refs = {p for event in events for p in event.get('candidate_packet_numbers', [])}
    checks = {}
    for number in sorted(refs):
        checks[number] = (verify_packet_reference(args.evidence_pcap, analysis.get('sha256'), packets[number])
                          if number in packets else {'status': 'unavailable'})
    verified = {number for number, check in checks.items() if check.get('status') == 'verified_packet_identity'}
    flows = [{'flow_id': event.get('flow_index'), 'weight': 1.0,
              'candidate_packets': event.get('candidate_packet_numbers', [])} for event in events]
    result = select_packets(flows, verified, args.budget)
    result['packet_identity_checks'] = [{'packet_number': n, 'status': c['status']} for n, c in checks.items()]
    result['truncated_flow_ids'] = [event.get('flow_index') for event in events
                                    if event.get('candidate_packet_count', 0) > len(event.get('candidate_packet_numbers', []))]
    result['weights'] = 'One per included flow; no model probability or threat claim.'
    result['scope'] = 'Only existing incident timeline findings and saved candidate references; omitted flows are not assessed.'
    out.write_text(json.dumps(result, indent=2, allow_nan=False))
    print('Wrote', out)


if __name__ == '__main__':
    main()
