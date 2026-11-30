from itertools import combinations

import pytest

from research.evidence_coverage import select_packets


def test_greedy_avoids_redundant_packet_review():
    flows = [{'flow_id': 'a', 'candidate_packets': [1, 2]},
             {'flow_id': 'b', 'candidate_packets': [3]},
             {'flow_id': 'c', 'candidate_packets': [4]}]
    result = select_packets(flows, {1, 2, 3, 4}, 2)
    assert [v['packet_number'] for v in result['selected_packets']] == [1, 3]
    assert result['covered_candidate_flow_ids'] == ['a', 'b']
    assert result['uncovered_flow_ids'] == ['c']


def test_only_verified_references_are_selectable():
    result = select_packets([{'flow_id': 0, 'candidate_packets': [1, 2]},
                             {'flow_id': 1, 'candidate_packets': []}], {2}, 5)
    assert result['selected_packets'][0]['packet_number'] == 2
    assert result['unavailable_candidates'] == [{'flow_id': 0, 'packet_numbers': [1]}]
    assert result['uncovered_flow_ids'] == [1]
    assert not select_packets([{'flow_id': 0, 'candidate_packets': [2]}], {2}, 0)['selected_packets']


def test_small_graph_meets_greedy_coverage_bound():
    flows = [{'flow_id': i, 'weight': i + 1, 'candidate_packets': refs} for i, refs in enumerate(
        [[1, 2], [1, 3], [2, 4], [3, 4], [4], [2, 3]])]
    budget = 2
    actual = select_packets(flows, {1, 2, 3, 4}, budget)['weighted_candidate_coverage']
    optimum = max(sum(f['weight'] for f in flows if set(c) & set(f['candidate_packets']))
                  for c in combinations([1, 2, 3, 4], budget))
    assert actual >= (1-(1-1/budget)**budget)*optimum


def test_rejects_invalid_data():
    with pytest.raises(ValueError): select_packets([], set(), -1)
    with pytest.raises(ValueError): select_packets([{'flow_id': 1}, {'flow_id': 1}], set(), 1)
    with pytest.raises(ValueError): select_packets([{'flow_id': 1, 'weight': -1}], set(), 1)
    with pytest.raises(ValueError): select_packets([{'flow_id': 1, 'candidate_packets': [True]}], {1}, 1)
