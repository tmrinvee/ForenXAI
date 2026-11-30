import numpy as np
import pytest
from research.exploratory_expanded_shap import verify_explanations, explain


def fixture():
    values = np.zeros((2, 3, 5))
    values[:, 0, :] = [[.5, .1, -.2, .0, .3], [.1, .2, .8, -.3, .4]]
    base = np.ones((2, 5)) * .5
    margins = base + values.sum(axis=1)
    exps = np.exp(margins - margins.max(axis=1, keepdims=True))
    probabilities = exps / exps.sum(axis=1, keepdims=True)
    return values, base, margins, probabilities, probabilities.argmax(axis=1)


def test_additivity_and_softmax_pass_for_each_class():
    assert verify_explanations(*fixture()) == (0, 0)


def test_incorrect_contribution_is_rejected():
    values, base, margins, probs, prediction = fixture()
    values[0, 2, 3] += .1
    with pytest.raises(ValueError, match='additivity'):
        verify_explanations(values, base, margins, probs, prediction)


def test_incorrect_probability_is_rejected():
    values, base, margins, probs, prediction = fixture()
    probs[0, 1] += .05
    with pytest.raises(ValueError, match='Softmax'):
        verify_explanations(values, base, margins, probs, prediction)


def test_untrusted_artifacts_rejected_without_loading(tmp_path):
    with pytest.raises(ValueError, match='Trusted'):
        explain(tmp_path, tmp_path / 'out')


def test_existing_output_rejected(tmp_path):
    with pytest.raises(FileExistsError):
        explain(tmp_path, tmp_path, trust_local_artifacts=True)
