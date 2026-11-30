"""Prevent the packaged Windows UI from rejecting its matching backend."""
import re
from pathlib import Path


def test_windows_frontend_expects_packaged_backend_model_id():
    root = Path(__file__).resolve().parents[2]
    code = (root / 'FORENXAI-Windows/frontend/FORENXAI.Desktop/Services/BackendProcessService.cs').read_text()
    backend = (root / 'FORENXAI-Windows/backend/app/main.py').read_text()
    front_id = re.search(r'modelId\.GetString\(\)\s*!=\s*"([^"]+)"', code).group(1)
    back_id = re.search(r'"model_id"\s*:\s*"([^"]+)"', backend).group(1)
    assert front_id == back_id
    compiled = (root / 'FORENXAI-Windows/frontend/FORENXAI.Desktop/publish/FORENXAI.Desktop.dll').read_bytes()
    assert front_id.encode('utf-16-le') in compiled


def test_windows_handover_contains_model_and_test_capture():
    root = Path(__file__).resolve().parents[2]
    package = root / 'FORENXAI-Windows'
    assert (package / 'backend/models/forenxai/exploratory_five_class/selected_adaptive.ubj').is_file()
    assert (package / 'backend/models/forenxai/exploratory_five_class/preprocessor.joblib').is_file()
    assert (package / 'FORENXAI-test-capture.pcap').read_bytes() == (root / 'FORENXAI-test-capture.pcap').read_bytes()
