"""Rerun status is separate from the last successfully saved case."""
import json
import sys
import types

import pytest
from fastapi import HTTPException


@pytest.fixture
def setup_case(monkeypatch, tmp_path):
    monkeypatch.setenv('FORENXAI_SURICATA_ENABLED', '0')
    fake = types.ModuleType('llama_cpp')
    fake.Llama = object
    monkeypatch.setitem(sys.modules, 'llama_cpp', fake)
    from app.api import analysis
    from app.services import case_service
    case_id = 'FX-20261119-120000'
    case = tmp_path / case_id
    evidence = case / 'evidence'
    evidence.mkdir(parents=True)
    (evidence / 'capture.pcap').write_bytes(b'test evidence')
    monkeypatch.setattr(analysis, 'get_cases_directory', lambda: tmp_path)
    monkeypatch.setattr(case_service, 'get_cases_directory', lambda: tmp_path)
    monkeypatch.setattr(analysis, 'extract_packets', lambda _: [])
    return analysis, case_service, case, case_id


def test_failed_rerun_preserves_old_analysis_and_exposes_failure(setup_case, monkeypatch):
    analysis, cases, case, case_id = setup_case
    previous = b'{"file_name":"capture.pcap","traffic_summary":{},"ml_analysis":{}}'
    (case / 'analysis.json').write_bytes(previous)
    def fail_extraction(**kwargs):
        raise RuntimeError('extractor failed')
    monkeypatch.setattr(analysis, 'generate_flow_csv', fail_extraction)

    with pytest.raises(HTTPException) as exc:
        analysis.start_analysis(analysis.AnalysisRequest(case_id=case_id, file_name='capture.pcap'))
    assert exc.value.status_code == 500
    assert (case / 'analysis.json').read_bytes() == previous
    attempt = json.loads((case / 'analysis_attempt.json').read_text())
    assert attempt['status'] == 'failed'
    assert attempt['started_at'] and attempt['finished_at'] and attempt['error'] == 'extractor failed'
    listed = cases.list_cases()[0]
    assert listed['status'] == 'Analyzed' and listed['analysis_exists']
    assert listed['status_display'] == 'Last attempt failed; previous result'
    assert cases.get_case_details(case_id)['last_analysis_attempt']['status'] == 'failed'


def test_concurrent_attempt_is_rejected_without_changing_status(setup_case):
    analysis, _, case, case_id = setup_case
    from app.services.analysis_attempt_service import acquire_case, begin_attempt
    original = begin_attempt(case, 'capture.pcap')
    lock = acquire_case(case)
    assert lock is not None
    try:
        with pytest.raises(HTTPException) as exc:
            analysis.start_analysis(analysis.AnalysisRequest(case_id=case_id, file_name='capture.pcap'))
        assert exc.value.status_code == 409
        assert json.loads((case / 'analysis_attempt.json').read_text()) == original
    finally:
        lock.release()


def test_saved_result_survives_attempt_status_write_failure(setup_case, monkeypatch):
    analysis, _, case, case_id = setup_case
    monkeypatch.setattr(analysis, 'generate_flow_csv', lambda **kwargs: case / 'dummy.csv')
    monkeypatch.setattr(analysis, 'classify_flow_csv', lambda _: {
        'summary': {'total_flows': 0, 'benign_flows': 0, 'threat_flows': 0,
                    'threat_percentage': 0, 'class_counts': {}}, 'findings': []})
    monkeypatch.setattr(analysis, 'explain_flow_csv', lambda *args, **kwargs: {
        'total_flows': 0, 'top_features_per_flow': 10, 'explanations': []})
    def fail_bookkeeping(*args, **kwargs):
        raise OSError('disk error during status write')
    monkeypatch.setattr(analysis, 'finish_attempt', fail_bookkeeping)

    result = analysis.start_analysis(analysis.AnalysisRequest(case_id=case_id, file_name='capture.pcap'))
    assert result['status'] == 'analysis_complete'
    assert result['attempt_record_warning']
    assert json.loads((case / 'analysis.json').read_text())['file_name'] == 'capture.pcap'
    assert json.loads((case / 'analysis_attempt.json').read_text())['status'] == 'running'


def test_progress_reports_real_stage_and_failure(setup_case, monkeypatch):
    analysis, _, case, case_id = setup_case
    assert analysis.analysis_progress(case_id) == {'status': 'not_started'}

    def fail_extraction(**kwargs):
        progress = analysis.analysis_progress(case_id)
        assert progress['status'] == 'running'
        assert progress['stage'] == 'Extracting network flow features'
        assert progress['started_at']
        assert 'percent' not in progress
        raise RuntimeError('extractor failed')

    monkeypatch.setattr(analysis, 'generate_flow_csv', fail_extraction)
    with pytest.raises(HTTPException):
        analysis.start_analysis(analysis.AnalysisRequest(case_id=case_id, file_name='capture.pcap'))
    progress = analysis.analysis_progress(case_id)
    assert progress['status'] == 'failed'
    assert progress['stage'] == 'Analysis failed'
    assert progress['error'] == 'extractor failed'


def test_progress_validates_case(setup_case):
    analysis, _, _, _ = setup_case
    with pytest.raises(HTTPException) as bad:
        analysis.analysis_progress('not-a-case')
    assert bad.value.status_code == 400
    with pytest.raises(HTTPException) as missing:
        analysis.analysis_progress('FX-20261119-120001')
    assert missing.value.status_code == 404


def test_progress_is_available_over_http(setup_case):
    from fastapi.testclient import TestClient
    from app.main import app

    _, _, _, case_id = setup_case
    client = TestClient(app)
    response = client.get(f'/analysis/{case_id}/progress')
    assert response.status_code == 200
    assert response.json() == {'status': 'not_started'}


def test_case_report_includes_evidence_linked_guidance_and_suricata_state(setup_case, monkeypatch):
    analysis, _, case, case_id = setup_case
    from app.services.report_service import build_case_report
    monkeypatch.delenv('FORENXAI_RAG_ENABLED', raising=False)
    monkeypatch.setattr(analysis, 'extract_packets', lambda _: [{
        'source_ip': '192.0.2.1', 'source_port': 4321,
        'destination_ip': '198.51.100.2', 'destination_port': 443,
        'protocol_number': 6, 'packet_number': 12}])
    monkeypatch.setattr(analysis, 'build_traffic_summary', lambda _: {'total_packets': 1, 'total_bytes': 60, 'protocols': {'TCP': 1}})
    monkeypatch.setattr(analysis, 'build_flows', lambda _: [])
    monkeypatch.setattr(analysis, 'generate_flow_csv', lambda **kwargs: case / 'dummy.csv')
    finding = {'flow_index': 4, 'predicted_class': 'DDoS', 'confidence': .9, 'is_threat': True,
               'probabilities': {'DDoS': .9, 'Benign': .1},
               'metadata': {'Timestamp': '2024-01-01T00:00:00+00:00', 'Src IP': '192.0.2.1',
                            'Src Port': 4321, 'Dst IP': '198.51.100.2', 'Dst Port': 443, 'Protocol': 6}}
    monkeypatch.setattr(analysis, 'classify_flow_csv', lambda _: {
        'summary': {'total_flows': 1, 'benign_flows': 0, 'threat_flows': 1, 'threat_percentage': 100, 'class_counts': {'DDoS': 1}},
        'findings': [finding]})
    monkeypatch.setattr(analysis, 'explain_flow_csv', lambda *args, **kwargs: {'total_flows': 0, 'top_features_per_flow': 10, 'explanations': []})
    monkeypatch.setattr(analysis, 'analyze_suricata', lambda _: {'status': 'not_configured', 'reason': 'test'})
    analysis.start_analysis(analysis.AnalysisRequest(case_id=case_id, file_name='capture.pcap'))
    saved = json.loads((case / 'analysis.json').read_text())
    assert saved['suricata_analysis']['status'] == 'not_configured'
    assert saved['case_recommendations']['recommendations'][0]['rag']['status'] == 'disabled'
    assert saved['incident_analysis']['incidents'][0]['priority_reason']
    report = build_case_report(case)
    rec = report['case_recommendations']['recommendations'][0]
    assert rec['predicted_class'] == 'DDoS'
    assert rec['flow_references'][0]['candidate_packet_numbers'] == [12]
    assert rec['flow_references'][0]['packet_reference_status'] == 'candidate tuple matches only'
    assert any(s['url'] == 'https://attack.mitre.org/techniques/T1498/' for s in rec['sources'])
    assert report['suricata_analysis']['status'] == 'not_configured'
