"""Numerical checks of the installed multiclass model's local explanations.

Synthetic feature vectors exercise implementation consistency, not accuracy or
compatibility with independently generated CICFlowMeter data.
"""
import numpy as np
import pandas as pd
import pytest

pytest.importorskip("shap")

from app.services.model_service import classify_dataframe, load_model_bundle
from app.services.shap_service import generate_shap_explanations


def test_shap_adds_to_predicted_class_margin_and_probabilities():
    bundle = load_model_bundle()
    columns = bundle["features"]
    values = np.vstack([np.zeros(len(columns)), np.ones(len(columns))])
    result = classify_dataframe(pd.DataFrame(values, columns=columns))
    explanation = generate_shap_explanations(result, top_n=len(columns))
    margins = bundle["model"].predict(result["_scaled_matrix"], output_margin=True)
    probabilities = bundle["model"].predict_proba(result["_scaled_matrix"])

    # Multiclass probabilities are the softmax of all class margins; SHAP
    # values themselves are not probabilities.
    shifted = margins - margins.max(axis=1, keepdims=True)
    softmax = np.exp(shifted) / np.exp(shifted).sum(axis=1, keepdims=True)
    np.testing.assert_allclose(softmax, probabilities, rtol=1e-5, atol=1e-6)
    assert explanation["output_space"] == "raw class score (margin), not probability"
    assert explanation["max_additivity_error"] < 1e-3
    for i, item in enumerate(explanation["explanations"]):
        class_id = list(bundle["classes"]).index(item["predicted_class"])
        assert len(item["contributors"]) == len(columns)
        assert sum(c["shap_value"] for c in item["contributors"]) == pytest.approx(
            item["all_feature_contributions_sum"], abs=1e-5
        )
        assert item["base_value"] + item["all_feature_contributions_sum"] == pytest.approx(
            float(margins[i, class_id]), rel=1e-4, abs=1e-4
        )
        assert item["predicted_class_raw_score"] == pytest.approx(
            float(margins[i, class_id]), rel=1e-4, abs=1e-4
        )


def test_inconsistent_shap_values_are_rejected(monkeypatch):
    """Do not display explanations that cannot reconstruct model output."""
    from app.services import shap_service

    real_tree_explainer = shap_service.shap.TreeExplainer

    def corrupt_explainer(*args, **kwargs):
        real = real_tree_explainer(*args, **kwargs)

        def explain(x):
            output = real(x)
            output.base_values = output.base_values + 1.0
            return output

        return explain

    bundle = load_model_bundle()
    result = classify_dataframe(pd.DataFrame(np.zeros((1, len(bundle['features']))),
                                             columns=bundle['features']))
    monkeypatch.setattr(shap_service.shap, 'TreeExplainer', corrupt_explainer)
    with pytest.raises(ValueError, match='do not reconstruct'):
        generate_shap_explanations(result)


@pytest.mark.parametrize("top_n", [0, -1, 1.5, True])
def test_invalid_top_n_is_rejected(top_n):
    with pytest.raises(ValueError, match="positive integer"):
        generate_shap_explanations({}, top_n=top_n)
