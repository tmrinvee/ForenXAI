import csv
import importlib.util
import io
import zipfile
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("tii_label_records", Path(__file__).resolve().parents[1] / "research" / "tii_label_records.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

FMT = "%d/%m/%Y %I:%M:%S %p"


def fixture(tmp_path, changes=None):
    source = tmp_path / "source.zip"
    row = {"Src IP": "192.0.2.1", "Src Port": "48592.0", "Dst IP": "198.51.100.1", "Dst Port": "53", "Protocol": "17.0", "Timestamp": "02/01/1970 08:08:48 AM", "Flow Duration": "3221.0", "Label": "Malicious", "Traffic Type": "Bruteforce", "Traffic Subtype": "Bruteforce DNS"}
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=m.SOURCE_FIELDS)
    writer.writeheader()
    writer.writerow(row)
    writer.writerow({**row, "Traffic Subtype": "other"})
    with zipfile.ZipFile(source, "w") as z:
        z.writestr("data.csv", buf.getvalue())
    second = m.timestamp_us(row["Timestamp"], FMT, m.offset_zone("+04:00"))
    review = {"source_row": "1", "capture_id": "reviewed-capture", "capture_sha256": "a" * 64, "evidence_id": "review-document", "start_us": str(second + 132085), "end_us": str(second + 132085 + 3221)}
    review.update(changes or {})
    manifest = tmp_path / "review.csv"
    with manifest.open("w", newline="") as f:
        w = csv.DictWriter(f, m.REVIEW_FIELDS)
        w.writeheader()
        w.writerow(review)
    return source, manifest


def test_converts_only_independently_reviewed_row(tmp_path):
    source, reviews = fixture(tmp_path)
    result = m.convert(source, m.sha256(source), reviews, tmp_path / "out", FMT, "+04:00")
    with (tmp_path / "out" / "label_records.csv").open(newline="") as f:
        rows = list(csv.DictReader(f))
    assert result["rows"] == 1
    assert rows[0]["capture_id"] == "reviewed-capture"
    assert rows[0]["label"] == "Bruteforce DNS"
    assert rows[0]["source_row"] == "1"
    assert rows[0]["src_port"] == "48592"


@pytest.mark.parametrize("changes", [
    {"capture_id": ""}, {"capture_sha256": ""}, {"evidence_id": ""},
    {"source_row": "3"}, {"start_us": ""}, {"end_us": "0"},
])
def test_missing_provenance_or_wrong_boundaries_fail_closed(tmp_path, changes):
    source, reviews = fixture(tmp_path, changes)
    with pytest.raises(ValueError):
        m.convert(source, m.sha256(source), reviews, tmp_path / "out", FMT, "+04:00")
    assert not (tmp_path / "out").exists()


def test_wrong_offset_and_source_hash_fail_closed(tmp_path):
    source, reviews = fixture(tmp_path)
    with pytest.raises(ValueError, match="boundaries"):
        m.convert(source, m.sha256(source), reviews, tmp_path / "out", FMT, "+00:00")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        m.convert(source, "0" * 64, reviews, tmp_path / "out", FMT, "+04:00")
    assert not (tmp_path / "out").exists()


def test_no_implicit_timezone_or_partial_date():
    with pytest.raises(ValueError):
        m.offset_zone("")
    with pytest.raises(ValueError, match="format"):
        m.timestamp_us("02/01/1970", "%d/%m/%Y", m.offset_zone("+00:00"))
