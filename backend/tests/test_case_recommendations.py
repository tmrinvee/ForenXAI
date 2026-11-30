from app.services.recommendation_service import build_case_recommendations, get_recommendation


def test_case_recommendations_ground_references_and_keep_candidates_qualified():
    findings = [
        {'flow_index': 4, 'predicted_class': 'DDoS', 'is_threat': True,
         'metadata': {'Timestamp': '2026-01-01 00:00:00', 'Src IP': '192.0.2.1', 'Dst IP': '192.0.2.2'}},
        {'flow_index': 8, 'predicted_class': 'DDoS', 'is_threat': True},
        {'flow_index': 9, 'predicted_class': 'Benign', 'is_threat': False},
        {'flow_index': 10, 'predicted_class': 'PortScan', 'is_threat': True},
    ]
    incidents = {'incidents': [{'incident_id': 'INC-0001', 'timeline': [
        {'flow_index': 4, 'candidate_packet_numbers': [2, 3], 'candidate_packet_count': 5}
    ]}]}
    result = build_case_recommendations(findings, incidents, 'a' * 64, max_flows_per_class=1)
    assert result['evidence_sha256'] == 'a' * 64
    assert [r['predicted_class'] for r in result['recommendations']] == ['DDoS', 'PortScan']
    ddos = result['recommendations'][0]
    assert ddos['flow_count'] == 2 and ddos['omitted_flow_references'] == 1
    ref = ddos['flow_references'][0]
    assert ref['incident_id'] == 'INC-0001' and ref['candidate_packet_numbers'] == [2, 3]
    assert ref['candidate_packet_list_truncated'] is True
    assert 'candidate' in ref['packet_reference_status']
    assert any(s['url'] == 'https://attack.mitre.org/techniques/T1498/' for s in ddos['sources'])
    assert 'not RAG' in result['method']
    missing = result['recommendations'][1]['flow_references'][0]
    assert missing['candidate_packet_numbers'] == []
    assert missing['packet_reference_status'] == 'no candidate packet references available'


def test_unknown_class_has_only_general_context_and_no_fabricated_references():
    item = build_case_recommendations([{'flow_index': 1, 'predicted_class': 'Unexpected'}], {})['recommendations'][0]
    assert item['source_coverage'] == 'general forensic context only'
    assert {s['id'] for s in item['sources']} == {'NIST-SP-800-86', 'NIST-SP-800-61r3'}
    assert item['flow_references'][0]['incident_id'] is None
    assert get_recommendation('API')['source_coverage'] == 'general and class-related'


def test_returned_guidance_cannot_mutate_curated_sources():
    item = get_recommendation('DDoS')
    item['sources'][0]['title'] = 'changed'
    item['actions'].clear()
    assert get_recommendation('DDoS')['sources'][0]['title'] != 'changed'
    assert get_recommendation('DDoS')['actions']


def test_nine_class_predictions_have_evidence_links_and_scoped_guidance():
    labels = ('DoS', 'DDoS', 'Reconnaissance', 'Brute Force', 'Exploit', 'Web Attack', 'MITM', 'Exfiltration')
    findings = [{'flow_index': index, 'predicted_class': label, 'is_threat': True,
                 'metadata': {'Src IP': '192.0.2.1'}} for index, label in enumerate(labels)]
    result = build_case_recommendations(findings, {}, 'a' * 64)
    items = {item['predicted_class']: item for item in result['recommendations']}
    assert set(items) == set(labels)
    for index, label in enumerate(labels):
        item = items[label]
        assert item['source_coverage'] == 'general and class-related'
        assert item['actions'] and item['summary']
        assert item['flow_references'][0]['flow_index'] == index
        assert item['flow_references'][0]['source_ip'] == '192.0.2.1'
        assert item['flow_references'][0]['candidate_packet_numbers'] == []
    assert 'other forms exist' in items['Reconnaissance']['sources'][-1]['relevance']
    assert 'does not establish a C2 channel' in items['Exfiltration']['sources'][-1]['relevance']
