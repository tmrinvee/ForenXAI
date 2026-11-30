"""Integration checks for the default five-class research model path."""
import numpy as np
import pandas as pd
import pytest

from app.services import five_class_bundle, model_service, shap_service


@pytest.fixture
def research(monkeypatch):
    monkeypatch.delenv('FORENXAI_MODEL_VARIANT', raising=False)
    bundle = model_service.load_model_bundle()
    frame = pd.DataFrame(np.zeros((2, len(bundle['features']))), columns=bundle['features'])
    return bundle, frame


def test_research_prediction_uses_saved_preprocessing_and_five_labels(research):
    bundle, frame = research
    frame.iloc[0, 2] = np.nan
    frame.iloc[1, 3] = np.inf
    result = model_service.classify_dataframe(frame)
    expected = frame.replace([np.inf, -np.inf], np.nan)
    expected = np.asarray(bundle['scaler'].transform(bundle['imputer'].transform(expected)), dtype=np.float32)
    np.testing.assert_array_equal(result['_scaled_matrix'], expected)
    assert result['model_info']['status'] == 'experimental_unvalidated'
    assert result['model_info']['classes'] == five_class_bundle.CLASSES
    assert set(result['findings'][0]['probabilities']) == set(five_class_bundle.CLASSES)
    assert sum(result['summary']['class_counts'].values()) == len(frame)


def test_missing_and_duplicate_required_features_fail_closed(research):
    bundle, frame = research
    with pytest.raises(ValueError, match='missing'):
        model_service.classify_dataframe(frame.drop(columns=[bundle['features'][0]]))
    duplicated = pd.concat([frame, frame[[bundle['features'][0]]]], axis=1)
    with pytest.raises(ValueError, match='Duplicate required'):
        model_service.classify_dataframe(duplicated)


def test_duplicate_csv_feature_rejected_before_pandas_mangling(research, tmp_path):
    bundle, frame = research
    csv_path = tmp_path / 'flows.csv'
    pd.concat([frame, frame[[bundle['features'][0]]]], axis=1).to_csv(csv_path, index=False)
    with pytest.raises(ValueError, match='Duplicate required'):
        model_service.classify_flow_csv(csv_path)


def test_five_class_shap_adds_to_model_margins(research):
    bundle, frame = research
    result = model_service.classify_dataframe(frame)
    explanation = shap_service.generate_shap_explanations(result, top_n=5)
    assert explanation['total_flows'] == 2
    margins = bundle['model'].predict(result['_scaled_matrix'], output_margin=True)
    for row, item in enumerate(explanation['explanations']):
        index = five_class_bundle.CLASSES.index(item['predicted_class'])
        assert item['predicted_class_raw_score'] == pytest.approx(margins[row, index], rel=5e-4, abs=5e-5)


def test_model_artifact_tampering_and_unknown_variant_fail(monkeypatch, tmp_path):
    monkeypatch.setattr(five_class_bundle, 'get_model_directory', lambda: tmp_path)
    root = tmp_path / 'exploratory_five_class'
    root.mkdir()
    (root / 'selected_adaptive.ubj').write_bytes(b'tampered')
    with pytest.raises(ValueError, match='SHA-256 mismatch'):
        five_class_bundle.load_five_class_bundle()
    monkeypatch.setenv('FORENXAI_MODEL_VARIANT', 'misspelled')
    with pytest.raises(ValueError, match='Unknown FORENXAI_MODEL_VARIANT'):
        model_service.load_model_bundle()


def test_default_bundle_is_five_class_and_legacy_cannot_be_selected(monkeypatch):
    monkeypatch.delenv('FORENXAI_MODEL_VARIANT', raising=False)
    bundle = model_service.load_model_bundle()
    assert bundle['classes'] == five_class_bundle.CLASSES
    assert bundle['model_info']['status'] == 'experimental_unvalidated'
    monkeypatch.setenv('FORENXAI_MODEL_VARIANT', 'legacy')
    with pytest.raises(ValueError, match='Only the exploratory-five research model is supported'):
        model_service.load_model_bundle()
    monkeypatch.setenv('FORENXAI_MODEL_VARIANT', 'exploratory-five')
    assert model_service.load_model_bundle() is bundle


def test_model_loads_with_only_five_class_artifacts(monkeypatch, tmp_path):
    import shutil
    source = five_class_bundle.get_model_directory() / 'exploratory_five_class'
    shutil.copytree(source, tmp_path / 'exploratory_five_class')
    monkeypatch.setattr(five_class_bundle, 'get_model_directory', lambda: tmp_path)
    monkeypatch.setattr(model_service, '_cached_bundle', None)
    monkeypatch.delenv('FORENXAI_MODEL_VARIANT', raising=False)
    assert model_service.load_model_bundle()['classes'] == five_class_bundle.CLASSES


def test_root_identifies_the_configured_five_class_model(monkeypatch):
    from app.main import root
    monkeypatch.delenv('FORENXAI_MODEL_VARIANT', raising=False)
    assert root()['model_id'] == model_service.load_model_bundle()['model_info']['id']
    monkeypatch.setenv('FORENXAI_MODEL_VARIANT', 'legacy')
    with pytest.raises(ValueError, match='Only the exploratory-five'):
        root()
