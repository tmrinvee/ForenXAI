import asyncio
import hashlib
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from app.api import mac
from app.main import app


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("FORENXAI_DATA_DIR", str(tmp_path))
    return TestClient(app)


def test_capture_is_stored_in_a_unique_existing_case_location(client, tmp_path):
    capture = b"example capture bytes"
    headers = {"content-type": "application/octet-stream"}
    before = datetime.now().replace(microsecond=0)
    responses = [client.post("/mac/evidence", params={"filename": "test.pcap"},
                             content=capture, headers=headers) for _ in range(2)]
    after = datetime.now().replace(microsecond=0)
    assert all(response.status_code == 201 for response in responses)
    first, second = (response.json() for response in responses)
    assert first["case_id"] != second["case_id"]
    for result in (first, second):
        acquired = datetime.strptime(result["case_id"], "FX-%Y%m%d-%H%M%S")
        assert before <= acquired <= after
    assert first["sha256"] == hashlib.sha256(capture).hexdigest().upper()
    assert first["file_size"] == len(capture)
    for result in (first, second):
        assert (tmp_path / "cases" / result["case_id"] / "evidence" / "test.pcap").read_bytes() == capture
    listed = client.get("/cases").json()["cases"]
    assert {item["case_id"] for item in listed} == {first["case_id"], second["case_id"]}


@pytest.mark.parametrize("name", ["../capture.pcap", "a\\b.pcap", "CON.pcap", "file.txt", "bad?.pcap"])
def test_upload_rejects_unsafe_names(client, tmp_path, name):
    response = client.post("/mac/evidence", params={"filename": name}, content=b"abc",
                           headers={"content-type": "application/octet-stream"})
    assert response.status_code == 400
    assert not (tmp_path / "cases").exists()


def test_upload_rejects_invalid_content_and_cleans_empty_case(client, tmp_path):
    wrong_type = client.post("/mac/evidence?filename=capture.pcap", content=b"abc")
    assert wrong_type.status_code == 415
    empty = client.post("/mac/evidence?filename=capture.pcap", content=b"",
                        headers={"content-type": "application/octet-stream"})
    assert empty.status_code == 400
    assert list((tmp_path / "cases").iterdir()) == []


def test_interrupted_upload_is_removed(monkeypatch, tmp_path):
    monkeypatch.setenv("FORENXAI_DATA_DIR", str(tmp_path))

    class InterruptedRequest:
        headers = {"content-type": "application/octet-stream"}

        async def stream(self):
            yield b"partial"
            raise ConnectionError("client disconnected")

    with pytest.raises(ConnectionError):
        asyncio.run(mac.acquire_evidence(InterruptedRequest(), "capture.pcap"))
    assert list((tmp_path / "cases").iterdir()) == []


def test_mac_interface_returns_frontend_index(client, monkeypatch, tmp_path):
    index = tmp_path / "index.html"
    index.write_text("<!doctype html><title>FORENXAI</title>")
    monkeypatch.setattr(mac, "FRONTEND_DIRECTORY", tmp_path)
    response = client.get("/mac/")
    assert response.status_code == 200
    assert "FORENXAI" in response.text
