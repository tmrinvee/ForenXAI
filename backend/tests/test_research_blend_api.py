"""Integration: actual PCAP parser/models/SHAP with a stubbed CICFlowMeter CSV.

This does not validate real CICFlowMeter feature semantics or Windows packaging.
"""
import json, shutil, sys, types
from pathlib import Path
import numpy as np
import pandas as pd
import pytest

pytest.importorskip('fastapi')
pytest.importorskip('scapy')
pytest.importorskip('shap')


def test_analysis_and_report_are_multiclass_only(monkeypatch,tmp_path):
    fake=types.ModuleType('llama_cpp');fake.Llama=object
    monkeypatch.setitem(sys.modules,'llama_cpp',fake)
    from app.api import analysis
    from app.services.model_service import get_expected_features
    from app.services import research_blend_service
    def should_not_load(): raise AssertionError("Binary research model must not run")
    monkeypatch.setattr(research_blend_service, "_load_bundle", should_not_load)

    monkeypatch.setattr(analysis,'get_cases_directory',lambda:tmp_path)
    case='FX-20261119-120000'; folder=tmp_path/case/'evidence';folder.mkdir(parents=True)
    fixture=Path(__file__).resolve().parents[1]/'research/study/synthetic_pilot/A/evidence.pcap'
    shutil.copyfile(fixture,folder/'capture.pcap')
    # Deterministic synthetic flow features exercise both predictions and SHAP;
    # they are not captured traffic or a model-performance evaluation.
    values={name:np.array([0.0, float(index + 1)])
            for index, name in enumerate(get_expected_features())}
    values.update({'Flow ID':['a','b'],'Src IP':['192.0.2.1']*2,'Src Port':[1234]*2,
                   'Dst IP':['192.0.2.2']*2,'Dst Port':[443]*2,'Protocol':[6]*2,
                   'Timestamp':['2024-01-01 00:00:00']*2})
    # This CSV stands in for CICFlowMeter: it is not extracted from the fixture PCAP.
    frame=pd.DataFrame(values);csv=tmp_path/'stubbed_cic_output.csv';frame.to_csv(csv,index=False)
    monkeypatch.setattr(analysis,'generate_flow_csv',lambda **kwargs:csv)
    response=analysis.start_analysis(analysis.AnalysisRequest(case_id=case,file_name='capture.pcap'))
    assert response['status']=='analysis_complete'
    saved=json.loads((tmp_path/case/'analysis.json').read_text())
    rows=saved['ml_analysis']['findings']
    assert len(rows)==2
    assert all('predicted_class' in row and 'research_blend' not in row for row in rows)
    assert 'research_analysis' not in saved and 'research_analysis' not in response
    assert len(saved['shap_analysis']['explanations'])==2
    assert len(saved['packets'])>0
    from app.services.report_service import _build_case_report_impl
    report=_build_case_report_impl(tmp_path/case)
    assert 'research_analysis' not in report and 'research_findings' not in report
    assert 'ml_summary' in report and 'threat_findings' in report


def test_legacy_case_shows_multiclass_view_without_changing_saved_evidence(monkeypatch, tmp_path):
    from app.api import analysis
    monkeypatch.setattr(analysis, 'get_cases_directory', lambda: tmp_path)
    case = tmp_path / 'FX-20261119-120000'
    case.mkdir()
    original = {'research_analysis': {'status': 'completed'},
                'ml_analysis': {'findings': [{'flow_index': 1, 'predicted_class': 'Benign',
                                             'research_blend': {'score': 0.9, 'flagged': True}}]},
                'packets': [], 'sha256': 'abc'}
    path = case / 'analysis.json'
    path.write_text(json.dumps(original))
    view = analysis.get_analysis(case.name)
    assert 'research_analysis' not in view
    assert 'research_blend' not in view['ml_analysis']['findings'][0]
    assert json.loads(path.read_text()) == original
