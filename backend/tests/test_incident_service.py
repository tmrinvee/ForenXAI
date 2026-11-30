from app.services.incident_service import build_incidents


def finding(index, ts, source='10.0.0.1', dest='10.0.0.2', confidence=.9, threat=True, probabilities=None):
    return {'flow_index': index, 'predicted_class': 'Attack' if threat else 'Benign', 'confidence': confidence,
            'is_threat': threat, 'probabilities': probabilities or {'Attack': confidence, 'Benign': 1-confidence},
            'metadata': {'Timestamp': ts, 'Src IP': source, 'Src Port': 1234,
                         'Dst IP': dest, 'Dst Port': 443, 'Protocol': 6}}


def test_grouping_respects_source_gap_and_total_duration():
    items = [finding(i, '2024-01-01 00:%02d:00' % i) for i in range(7)]
    items += [finding(10, '2024-01-01 00:00:00', source='10.0.0.3')]
    result = build_incidents(items, [])
    assert sorted(x['flow_count'] for x in result['incidents']) == [1, 1, 6]
    assert [x['flow_index'] for x in next(x for x in result['incidents'] if x['flow_count'] == 6)['timeline']] == list(range(6))


def test_uncertain_benign_not_silently_excluded_and_missing_time_isolated():
    items = [finding(1, '', confidence=.55, threat=False), finding(2, '', confidence=.55, threat=False),
             finding(3, '2024-01-01 00:00:00', confidence=.99, threat=False)]
    result = build_incidents(items, [])
    assert result['incident_count'] == 2
    assert result['review_flow_count'] == 2
    assert all(i['timeline'][0]['review_required'] for i in result['incidents'])


def test_tuple_references_are_candidates_and_reverse_direction_matches():
    packet = {'source_ip': '10.0.0.2', 'source_port': 443, 'destination_ip': '10.0.0.1',
              'destination_port': 1234, 'protocol_number': 6, 'packet_number': 42}
    result = build_incidents([finding(9, '2024-01-01 00:00:00')], [packet], 'abcd')
    assert result['evidence_sha256'] == 'abcd'
    assert result['incidents'][0]['timeline'][0]['candidate_packet_numbers'] == [42]
    assert 'not verified' in result['limitations']


def test_small_margin_and_invalid_confidence_trigger_review():
    values = [finding(1, '2024-01-01 00:00:00', confidence=.8, probabilities={'a': .51, 'b': .49}),
              finding(2, '2024-01-01 00:00:01', confidence=float('nan'))]
    result = build_incidents(values, [])
    assert result['review_flow_count'] == 2
    assert result['incidents'][0]['timeline'][1]['confidence'] is None


def test_grouping_evaluator_counts_uncovered_true_pairs():
    from research.evaluate_incidents import metrics
    result = metrics([[1, 2]], {'1': 'A', '2': 'A', '3': 'A', '4': 'B'})
    assert result['pair_precision'] == 1
    assert result['pair_recall'] == 1/3
    assert result['covered_flows'] == 2


def test_ambiguous_dates_are_not_guessed_or_grouped():
    result = build_incidents([finding(1, '03/04/2024 10:00:00'), finding(2, '03/04/2024 10:00:01')], [])
    assert result['incident_count'] == 2
    assert result['review_flow_count'] == 2


def test_evaluation_compares_review_policies_on_labeled_errors():
    from research.evaluate_incidents import evaluate
    values = [finding(1, '2024-01-01 00:00:00', confidence=.9),
              finding(2, '2024-01-01 00:01:00', confidence=.55, threat=False)]
    result = evaluate({'findings': values, 'incident_labels': {'1': 'a', '2': 'a'},
                       'prediction_errors': {'1': False, '2': True}})
    assert result['review_policies']['always_classify']['automated_error_rate'] == .5
    assert result['review_policies']['confidence_only']['automated_error_rate'] == 0
    assert result['proposed']['pair_recall'] == 1


def test_priority_reason_discloses_inputs_and_is_not_risk_prediction():
    items = [finding(1, '2024-01-01 00:00:00', dest='10.0.0.2'),
             finding(2, '2024-01-01 00:00:01', dest='10.0.0.3', confidence=.55)]
    incident = build_incidents(items, [])['incidents'][0]
    assert incident['priority_score'] == sum(incident['priority_factors'].values())
    assert incident['priority_factors']['predicted_threat'] == 30
    assert incident['priority_factors']['additional_flows'] == 10
    assert incident['priority_factors']['additional_destinations'] == 5
    assert incident['priority_factors']['uncertainty_or_missing_metadata'] == 20
    assert '2 flow(s)' in incident['priority_reason']
    assert 'not a calibrated risk' in incident['priority_reason']
