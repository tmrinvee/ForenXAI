from fastapi.testclient import TestClient

from app.main import app
from app.utils.runtime_paths import get_cases_directory


def test_storage_configuration_follows_backend_override(monkeypatch, tmp_path):
    data_dir = tmp_path / "custom data directory"
    monkeypatch.setenv("FORENXAI_DATA_DIR", str(data_dir))

    response = TestClient(app).get("/configuration/storage")

    assert response.status_code == 200
    assert response.json() == {"cases_directory": str((data_dir / "cases").resolve())}
    assert get_cases_directory() == data_dir / "cases"
    assert (data_dir / "cases").is_dir()


def test_storage_configuration_uses_development_default(monkeypatch):
    monkeypatch.delenv("FORENXAI_DATA_DIR", raising=False)

    response = TestClient(app).get("/configuration/storage")

    assert response.status_code == 200
    assert response.json()["cases_directory"] == str(get_cases_directory().resolve())
