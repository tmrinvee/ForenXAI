"""Reviews must never migrate to a different analysis of a case."""
import json

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.api import analysis
from app.services import case_service


@pytest.fixture
def case(monkeypatch, tmp_path):
    case_id = 'FX-20261119-120000'
    case = tmp_path / case_id
    evidence = case / 'evidence'
    evidence.mkdir(parents=True)
    (evidence / 'capture.pcap').write_bytes(b'capture')
    monkeypatch.setattr(analysis, 'get_cases_directory', lambda: tmp_path)
    monkeypatch.setattr(case_service, 'get_cases_directory', lambda: tmp_path)
    monkeypatch.setattr(analysis, 'extract_packets', lambda _: [])
    monkeypatch.setattr(analysis, 'generate_flow_csv', lambda **kw: case / 'features.csv')
    monkeypatch.setattr(analysis, 'classify_flow_csv', lambda _: {
        'summary': {'total_flows': 1, 'benign_flows': 0, 'threat_flows': 1,
                    'threat_percentage': 100, 'class_counts': {'attack': 1}},
        'findings': [{'flow_index': 0, 'predicted_class': 'attack',
                      'is_threat': True, 'confidence': 0.9, 'metadata': {}}]})
    monkeypatch.setattr(analysis, 'get_recommendation', lambda _: {})
    monkeypatch.setattr(analysis, 'explain_flow_csv', lambda *a, **kw: {
        'total_flows': 0, 'top_features_per_flow': {}, 'explanations': []})
    return TestClient(app), case, case_id


def test_legacy_and_rerun_review_isolation(case, monkeypatch):
    client, folder, case_id = case
    # Existing cases and reviews without a revision remain usable.
    legacy = {'case_id': case_id, 'file_name': 'capture.pcap', 'sha256': 'old',
              'traffic_summary': {}, 'flow_summary': {},
              'ml_analysis': {'summary': {}, 'findings': [
                  {'flow_index': 0, 'predicted_class': 'attack', 'is_threat': True}]}}
    (folder / 'analysis.json').write_text(json.dumps(legacy))
    review = {'flow_index': 0, 'decision': 'Confirmed', 'notes': 'legacy'}
    assert client.post(f'/analysis/{case_id}/review', json=review).status_code == 200
    assert client.get(f'/analysis/{case_id}/reviews').json()['total_reviews'] == 1

    # Failed reruns preserve both the previous analysis and its visible review.
    monkeypatch.setattr(analysis, 'generate_flow_csv', lambda **kw: (_ for _ in ()).throw(RuntimeError('failed')))
    assert client.post('/analysis/start', json={'case_id': case_id, 'file_name': 'capture.pcap'}).status_code == 500
    assert client.get(f'/analysis/{case_id}/reviews').json()['total_reviews'] == 1
    assert case_service.get_case_details(case_id)['total_reviews'] == 1

    # A successful rerun gets a new revision and quarantines, but preserves, old reviews.
    monkeypatch.setattr(analysis, 'generate_flow_csv', lambda **kw: folder / 'features.csv')
    assert client.post('/analysis/start', json={'case_id': case_id, 'file_name': 'capture.pcap'}).status_code == 200
    revision = client.get(f'/analysis/{case_id}').json()['analysis_id']
    assert revision
    assert client.get(f'/analysis/{case_id}/reviews').json()['total_reviews'] == 0
    assert case_service.get_case_details(case_id)['total_reviews'] == 0
    assert not case_service.list_cases()[0]['has_reviews']
    report = client.get(f'/analysis/{case_id}/report').json()
    assert report['review_summary']['total_reviews'] == 0
    assert not report['threat_findings'][0]['investigator_review']
    assert client.post(f'/analysis/{case_id}/review', json=review).status_code == 409
    assert client.post(f'/analysis/{case_id}/review', json={**review, 'flow_index': 123}).status_code == 409

    review.update(analysis_id=revision, decision='Rejected', notes='new')
    assert client.post(f'/analysis/{case_id}/review', json=review).status_code == 200
    current = client.get(f'/analysis/{case_id}/reviews').json()
    assert current['analysis_id'] == revision
    assert current['reviews'][0]['notes'] == 'new'
    assert case_service.get_case_details(case_id)['total_reviews'] == 1
    assert case_service.list_cases()[0]['has_reviews']
    report = client.get(f'/analysis/{case_id}/report').json()
    assert report['review_summary']['rejected'] == 1
    assert report['threat_findings'][0]['investigator_review']['notes'] == 'new'
    records = json.loads((folder / 'reviews/investigator_reviews.json').read_text())
    assert len(records) == 2
    assert {record['notes'] for record in records} == {'legacy', 'new'}

    # Replacing a review of the current flow does not destroy historical reviews.
    review['decision'] = 'Inconclusive'
    assert client.post(f'/analysis/{case_id}/review', json=review).status_code == 200
    records = json.loads((folder / 'reviews/investigator_reviews.json').read_text())
    assert len(records) == 2
    assert {record['decision'] for record in records} == {'Confirmed', 'Inconclusive'}


def test_review_conflicts_with_in_progress_analysis(case):
    from app.services.analysis_attempt_service import acquire_case

    client, folder, case_id = case
    lock = acquire_case(folder)
    try:
        response = client.post(f'/analysis/{case_id}/review', json={
            'flow_index': 0, 'decision': 'Confirmed', 'notes': ''})
        assert response.status_code == 409
        assert not (folder / 'reviews').exists()
    finally:
        lock.release()
