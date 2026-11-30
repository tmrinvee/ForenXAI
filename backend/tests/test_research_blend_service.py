"""Regression coverage for the frozen research model and desktop row mapping."""
from pathlib import Path
import shutil
import joblib
import numpy as np
import pandas as pd
import pytest

from app.services import research_blend_service as service
from app.services.incident_service import build_incidents
from research.locked_blend_model import predict
from sklearn.impute import SimpleImputer

RUN = Path(__file__).resolve().parents[1] / 'research' / 'runs'


@pytest.fixture
def sample():
    # Synthetic values exercise the reference and portable implementations;
    # these are not captured flows and cannot measure detection performance.
    rng = np.random.default_rng(2301)
    values = np.power(10.0, rng.uniform(-3.0, 7.0, (64, len(service.FEATURE_ALIASES))))
    values[rng.random(values.shape) < 0.1] = 0.0
    return pd.DataFrame(values, columns=service.FEATURE_ALIASES.keys())


def reference_artifact():
    artifact = joblib.load(RUN/'locked_blend_7p5'/'model.joblib')
    # The historical artifact's sklearn 1.6 imputer lacks attributes required
    # by newer sklearn. Recreate only its median transform for this test from
    # the saved statistics, without altering the on-disk artifact.
    medians = artifact['imputer'].statistics_
    artifact['imputer'] = SimpleImputer(strategy='median', keep_empty_features=True).fit([medians])
    return artifact


def findings(n):
    return [{'flow_index': i} for i in range(n)]


def test_portable_scores_and_flags_reproduce_locked_model(sample):
    original=reference_artifact()
    expected,flags=predict(original,sample)
    # Test the desktop CICFlowMeter column aliases, not only CSE names.
    desktop=sample.rename(columns=service.FEATURE_ALIASES)
    result=service.analyze_research_flows(desktop,findings(len(desktop)))
    assert result['status']=='completed'
    np.testing.assert_allclose([r['score'] for r in result['findings']],expected,rtol=0,atol=2e-7)
    assert [r['flagged'] for r in result['findings']]==flags.tolist()
    assert result['flagged_flows']==int(flags.sum())
    assert 'not a calibrated probability' in result['notice']
    assert result['feature_mapping']==service.FEATURE_ALIASES
    assert result['feature_semantics_verified'] is False


def test_missing_and_nonfinite_values_use_frozen_imputer(sample):
    data=sample.iloc[:10].copy()
    data.loc[0,'Flow Duration']=np.nan
    data.loc[1,'Flow Byts/s']=np.inf
    original=reference_artifact()
    expected,_=predict(original,data.replace([np.inf,-np.inf],np.nan))
    result=service.analyze_research_flows(data,findings(len(data)))
    assert result['imputed_values']>=2
    np.testing.assert_allclose([r['score'] for r in result['findings']],expected,atol=2e-7,rtol=0)


def test_incompatible_schema_and_row_alignment_are_unavailable(sample):
    rows=findings(2)
    result=service.attach_research_findings(sample.iloc[:2].drop(columns=['Flow Duration']),rows)
    assert result['status']=='unavailable' and 'Flow Duration' in result['reason']
    assert all('research_blend' not in row for row in rows)
    result=service.attach_research_findings(sample.iloc[:2],[{'flow_index':1},{'flow_index':0}])
    assert result['status']=='unavailable' and 'aligned' in result['reason']
    duplicate=sample.iloc[:2].copy();duplicate['Total Fwd Packet']=duplicate['Tot Fwd Pkts']
    assert 'Ambiguous' in service.attach_research_findings(duplicate,findings(2))['reason']


def test_corrupt_or_missing_model_is_not_reported_as_benign(monkeypatch,tmp_path,sample):
    monkeypatch.setattr(service,'get_model_directory',lambda:tmp_path)
    service._load_bundle.cache_clear()
    try:
        rows=findings(1);result=service.attach_research_findings(sample.iloc[:1],rows)
        assert result['status']=='unavailable' and 'reason' in result
        assert 'research_blend' not in rows[0]
    finally:
        service._load_bundle.cache_clear()


def test_modified_artifact_is_rejected(monkeypatch,tmp_path,sample):
    source=Path(__file__).resolve().parents[1]/'models/forenxai/research_blend'
    dest=tmp_path/'research_blend';shutil.copytree(source,dest)
    with (dest/'ordinary.ubj').open('ab') as f: f.write(b'corrupt')
    monkeypatch.setattr(service,'get_model_directory',lambda:tmp_path)
    service._load_bundle.cache_clear()
    try:
        rows=findings(1);result=service.attach_research_findings(sample.iloc[:1],rows)
        assert result['status']=='unavailable' and 'checksum mismatch' in result['reason']
        assert 'research_blend' not in rows[0]
    finally:
        service._load_bundle.cache_clear()


def test_experimental_flag_does_not_affect_multiclass_triage():
    finding={'flow_index':0,'predicted_class':'Benign','confidence':.99,'is_threat':False,
        'probabilities':{'Benign':.99,'Attack':.01},'research_blend':{'score':.2,'flagged':True},
        'metadata':{'Timestamp':'2024-01-01 00:00:00','Src IP':'192.0.2.1','Dst IP':'192.0.2.2',
                    'Src Port':1234,'Dst Port':443,'Protocol':6}}
    result=build_incidents([finding],[])
    assert result['review_flow_count']==0
    assert result['incident_count']==0
    # A multiclass threat still appears and its triage is independent of the
    # research flag, including when a saved case contains that older field.
    finding.update(predicted_class='Attack', is_threat=True)
    flagged=build_incidents([finding],[])
    finding.pop('research_blend')
    assert flagged==build_incidents([finding],[])
    assert flagged['incidents'][0]['timeline'][0]['predicted_class']=='Attack'
