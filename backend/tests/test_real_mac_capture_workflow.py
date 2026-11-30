"""End-to-end PCAP smoke test; not an accuracy or extractor-parity test."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import pytest


BACKEND = Path(__file__).resolve().parents[1]
CAPTURE = BACKEND.parent / 'FORENXAI-test-capture.pcap'


def run_case():
    """Run in a fresh process to isolate model caches and environment selection."""
    from fastapi.testclient import TestClient
    from app.main import app

    with TestClient(app) as client:
        payload = CAPTURE.read_bytes()
        upload = client.post('/mac/evidence', params={'filename': CAPTURE.name}, content=payload,
                             headers={'content-type': 'application/octet-stream'})
        assert upload.status_code == 201, upload.text
        evidence = upload.json()
        assert evidence['sha256'] == hashlib.sha256(payload).hexdigest().upper()
        case = evidence['case_id']
        result = client.post('/analysis/start', json={'case_id': case, 'file_name': evidence['file_name']})
        assert result.status_code == 200, result.text
        summary = result.json()
        assert summary['status'] == 'analysis_complete'
        assert summary['total_packets'] == 38 and summary['ml_total_flows'] > 0
        assert summary['shap_explanations'] == summary['ml_total_flows']
        saved = client.get(f'/analysis/{case}')
        assert saved.status_code == 200, saved.text
        analysis = saved.json()
        findings = analysis['ml_analysis']['findings']
        assert findings and analysis['sha256'] == evidence['sha256']
        assert {f['predicted_class'] for f in findings} <= {
            'Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance'}
        assert analysis['flow_extraction']['feature_semantics_verified'] is False
        assert analysis['ml_analysis']['model_info']['id'] == 'exploratory-five-class-xgboost-adaptive'
        assert analysis['ml_analysis']['model_info']['status'] == 'experimental_unvalidated'
        review = client.post(f'/analysis/{case}/review', json={
            'flow_index': findings[0]['flow_index'], 'decision': 'Inconclusive',
            'notes': 'PCAP smoke test investigator note', 'analysis_id': analysis['analysis_id']})
        assert review.status_code == 200, review.text
        stored = client.get(f'/analysis/{case}/reviews')
        assert stored.status_code == 200 and stored.json()['total_reviews'] == 1, stored.text
        report = client.get(f'/analysis/{case}/report')
        assert report.status_code == 200, report.text
        assert 'PCAP smoke test investigator note' in report.text
        assert report.json()['case']['sha256'] == evidence['sha256']
        assert report.json()['model_info']['id'] == 'exploratory-five-class-xgboost-adaptive'
        assert report.json()['model_info']['status'] == 'experimental_unvalidated'


@pytest.mark.skipif(sys.platform != 'darwin', reason='Mac extractor end-to-end test requires macOS')
@pytest.mark.parametrize('variant', [None, 'exploratory-five'])
def test_real_capture_analysis_review_and_report(tmp_path, variant):
    env = os.environ.copy()
    env.update({'FORENXAI_DATA_DIR': str(tmp_path), 'FORENXAI_RAG_ENABLED': '0',
                'FORENXAI_SURICATA_ENABLED': '0', 'OPENBLAS_NUM_THREADS': '1',
                'OMP_NUM_THREADS': '1', 'MKL_NUM_THREADS': '1'})
    env['PYTHONPATH'] = str(BACKEND) + os.pathsep + env.get('PYTHONPATH', '')
    if variant is None:
        env.pop('FORENXAI_MODEL_VARIANT', None)
    else:
        env['FORENXAI_MODEL_VARIANT'] = variant
    run = subprocess.run([sys.executable, str(Path(__file__).resolve())], cwd=BACKEND,
                         env=env, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout[-5000:] + '\n' + run.stderr[-5000:]


if __name__ == '__main__':
    run_case()
