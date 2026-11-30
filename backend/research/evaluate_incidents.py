"""Evaluate grouping and review policies against independently annotated flow IDs.

Run from backend: python -m research.evaluate_incidents annotated.json
See research/README.md for the input format and experimental limits.
"""
import argparse
from collections import Counter, defaultdict
import json
from app.services.incident_service import build_incidents, _time, _number, CONFIDENCE_THRESHOLD


def metrics(groups, truth):
    """Pairwise precision/recall without enumerating all pairs."""
    choose2 = lambda n: n * (n - 1) // 2
    relevant = {str(k): str(v) for k, v in truth.items() if v is not None}
    group_sizes, intersection, assigned = [], Counter(), set()
    for group in groups:
        members = [str(i) for i in group if str(i) in relevant]
        if any(i in assigned for i in members) or len(members) != len(set(members)):
            raise ValueError('A flow appears in multiple groups')
        assigned.update(members)
        group_sizes.append(len(members))
        intersection.update((len(group_sizes), relevant[i]) for i in members)
    labels = Counter(relevant[i] for i in assigned)
    tp = sum(choose2(n) for n in intersection.values())
    predicted_pairs = sum(choose2(n) for n in group_sizes)
    true_pairs = sum(choose2(n) for n in labels.values())
    all_pairs = sum(choose2(n) for n in Counter(relevant.values()).values())
    return {'annotated_flows': len(relevant), 'covered_flows': len(assigned), 'group_count': len(groups),
            'pair_precision': tp / predicted_pairs if predicted_pairs else None,
            'pair_recall': tp / all_pairs if all_pairs else None,
            'within_covered_pair_recall': tp / true_pairs if true_pairs else None,
            'true_pairs': all_pairs, 'correct_pairs': tp}


def evaluate(data):
    findings = data['findings']
    truth = data['incident_labels']
    ids = [str(f['flow_index']) for f in findings]
    if len(ids) != len(set(ids)):
        raise ValueError('flow_index values must be unique')
    eligible = [f for f in findings if f.get('is_threat')]
    individual = [[f['flow_index']] for f in eligible]
    fixed = defaultdict(list)
    for f in eligible:
        meta = f.get('metadata') or {}
        t = _time(meta.get('Timestamp'))
        source = meta.get('Src IP')
        key = (source, int(t // 300)) if source and t is not None else ('isolated', f['flow_index'])
        fixed[key].append(f['flow_index'])
    result = build_incidents(findings, data.get('packets', []))
    proposed = [[e['flow_index'] for e in incident['timeline']] for incident in result['incidents']]
    # Baselines and proposed policy can cover different flows: report coverage explicitly.
    review_ids = {str(e['flow_index']) for i in result['incidents'] for e in i['timeline'] if e['review_required']}
    errors = data.get('prediction_errors', {})
    scored = {str(k): bool(v) for k, v in errors.items()}
    def policy(flagged):
        accepted = set(ids) - flagged
        assessed = accepted & scored.keys()
        return {'total_flows': len(ids), 'review_flows': len(flagged),
                'review_fraction': len(flagged)/len(ids) if ids else None,
                'automated_scored_flows': len(assessed),
                'automated_error_rate': sum(scored[i] for i in assessed)/len(assessed) if assessed else None}
    confidence_only = {str(f['flow_index']) for f in findings
                       if (value := _number(f.get('confidence'))) is None or value < CONFIDENCE_THRESHOLD}
    return {'flow_level': metrics(individual, truth), 'fixed_host_window': metrics(list(fixed.values()), truth),
            'proposed': metrics(proposed, truth),
            'review_policies': {'always_classify': policy(set()), 'confidence_only': policy(confidence_only),
                                'confidence_margin_metadata': policy(review_ids)}}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('input', help='JSON file containing findings and independent incident labels')
    args = p.parse_args()
    with open(args.input, encoding='utf-8') as f:
        data = json.load(f)
    print(json.dumps(evaluate(data), indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
