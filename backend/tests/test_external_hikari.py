import pytest
pytest.importorskip('torch')
from research.external_hikari import MAPPING,CATEGORIES
from research.training_experiment import FEATURES


def test_fixed_mapping_has_unique_compatible_training_columns():
    assert len(MAPPING)==5
    assert set(MAPPING).issubset(FEATURES)
    assert len(set(MAPPING.values()))==len(MAPPING)


def test_published_category_mapping_is_binary():
    assert CATEGORIES['background']==0 and CATEGORIES['benign']==0
    assert all(CATEGORIES[name]==1 for name in ('bruteforce','bruteforcexml','probing','xmrigcccryptominer'))
