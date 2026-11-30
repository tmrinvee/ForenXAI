"""Saved analyses must retain their original model identity after migration."""
import json

import pytest
from fastapi.testclient import TestClient

from app.api import analysis
from app.main import app
from app.services import case_service


@pytest.mark.parametrize('model_info', [None, {'id': 'previous-sixteen-class', 'status': 'historical'}])
def test_existing_case_report_does_not_claim_current_model(tmp_path, monkeypatch, model_info):
    case_id = 'FX-20260101-120000'
    case = tmp_path / case_id
    case.mkdir()
    saved = {
        'case_id': case_id,
        'file_name': 'historical.pcap',
        'sha256': 'a' * 64,
        'traffic_summary': {},
        'flow_summary': {},
        'ml_analysis': {
            'summary': {'class_counts': {'PortScan': 1}},
            'findings': [{'flow_index': 0, 'predicted_class': 'PortScan',
                          'is_threat': True, 'confidence': 0.8}],
        },
    }
    if model_info is not None:
        saved['ml_analysis']['model_info'] = model_info
    path = case / 'analysis.json'
    original = json.dumps(saved).encode()
    path.write_bytes(original)
    monkeypatch.setattr(analysis, 'get_cases_directory', lambda: tmp_path)
    monkeypatch.setattr(case_service, 'get_cases_directory', lambda: tmp_path)

    with TestClient(app) as client:
        response = client.get(f'/analysis/{case_id}/report')
        assert response.status_code == 200, response.text
        report = response.json()
        assert report['model_info'] == model_info
        assert report['ml_summary']['class_counts'] == {'PortScan': 1}
        assert report['threat_findings'][0]['predicted_class'] == 'PortScan'
        assert client.get(f'/analysis/{case_id}').json()['ml_analysis'] == saved['ml_analysis']
    assert path.read_bytes() == original
