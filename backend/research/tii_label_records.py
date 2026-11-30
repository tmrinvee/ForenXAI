#!/usr/bin/env python3
"""Prepare reviewed TII flow labels for association; never infer capture identity."""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import ipaddress
import json
import re
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

SOURCE_FIELDS = ("Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Label", "Traffic Type", "Traffic Subtype")
REVIEW_FIELDS = ("source_row", "capture_id", "capture_sha256", "evidence_id", "start_us", "end_us")
OUTPUT_FIELDS = ("label_id", "capture_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "start_us", "end_us", "label", "evidence_id", "source_row", "capture_sha256", "source_label", "source_traffic_type", "source_timestamp")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def whole(value: str, field: str, low: int | None = None, high: int | None = None) -> int:
    try:
        number = Decimal(value.strip())
        if not number.is_finite() or number != number.to_integral_value():
            raise ValueError
        result = int(number)
    except (InvalidOperation, ValueError, AttributeError) as exc:
        raise ValueError(f"{field} must be a finite whole number") from exc
    if low is not None and result < low or high is not None and result > high:
        raise ValueError(f"{field} out of range")
    return result


def offset_zone(value: str) -> timezone:
    m = re.fullmatch(r"([+-])(\d{2}):(\d{2})", value)
    if not m or int(m[2]) > 23 or int(m[3]) > 59:
        raise ValueError("UTC offset must be explicit in +HH:MM or -HH:MM form")
    minutes = (int(m[2]) * 60 + int(m[3])) * (1 if m[1] == "+" else -1)
    return timezone(timedelta(minutes=minutes))


def timestamp_us(value: str, fmt: str, zone: timezone) -> int:
    # Timestamp granularity is seconds; a matching second does not establish
    # the subsecond boundary, hence exact boundaries must come from review.
    if not all(part in fmt for part in ("%Y", "%m", "%d", "%S")) or not ("%H" in fmt or "%I" in fmt and "%p" in fmt) or "%M" not in fmt:
        raise ValueError("timestamp format must explicitly include year, month, day, hour, minute and second")
    try:
        dt = datetime.strptime(value.strip(), fmt)
    except ValueError as exc:
        raise ValueError(f"timestamp does not match explicit format: {value!r}") from exc
    if dt.microsecond:
        raise ValueError("timestamp must have second precision")
    utc = dt.replace(tzinfo=zone).astimezone(timezone.utc)
    delta = utc - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1_000_000


def headers(reader: csv.DictReader, required: tuple[str, ...], name: str) -> None:
    fields = reader.fieldnames or []
    if not fields or len(fields) != len(set(fields)) or set(required) - set(fields):
        raise ValueError(f"{name} missing required columns or contains duplicates: {', '.join(required)}")


def load_reviews(path: Path) -> tuple[dict[int, dict[str, str]], str]:
    before = sha256(path)
    result = {}
    with path.open(newline="", encoding="utf-8-sig") as stream:
        r = csv.DictReader(stream)
        headers(r, REVIEW_FIELDS, "review file")
        for row in r:
            if None in row or any(v is None for v in row.values()):
                raise ValueError("malformed review row")
            number = whole(row["source_row"], "source_row", 1)
            if number in result:
                raise ValueError("duplicate reviewed source row")
            if not row["capture_id"].strip() or not row["evidence_id"].strip():
                raise ValueError("capture_id and evidence_id must be provided by review")
            if not re.fullmatch(r"[0-9a-fA-F]{64}", row["capture_sha256"].strip()):
                raise ValueError("capture_sha256 must be an explicit SHA-256")
            row["start_us"] = str(whole(row["start_us"], "start_us"))
            row["end_us"] = str(whole(row["end_us"], "end_us"))
            result[number] = row
    if not result or sha256(path) != before:
        raise ValueError("review file is empty or changed during reading")
    return result, before


def convert(source: Path, source_hash: str, reviews: Path, out: Path, fmt: str, offset: str) -> dict:
    if out.exists():
        raise ValueError("output directory already exists")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", source_hash):
        raise ValueError("source SHA-256 must be explicit")
    if sha256(source) != source_hash.lower():
        raise ValueError("source SHA-256 mismatch")
    selected, review_hash = load_reviews(reviews)
    zone = offset_zone(offset)
    rows = []
    with zipfile.ZipFile(source) as archive:
        members = [info for info in archive.infolist() if info.filename == "data.csv" and not info.is_dir()]
        if len(members) != 1:
            raise ValueError("expected exactly one data.csv member")
        with archive.open(members[0]) as raw, io.TextIOWrapper(raw, encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            headers(reader, SOURCE_FIELDS, "source file")
            for number, row in enumerate(reader, 1):
                if number not in selected:
                    if number > max(selected):
                        break
                    continue
                if None in row or any(v is None for v in row.values()):
                    raise ValueError(f"source row {number}: wrong column count")
                review = selected[number]
                start, end = int(review["start_us"]), int(review["end_us"])
                duration = whole(row["Flow Duration"], "Flow Duration", 0)
                second = timestamp_us(row["Timestamp"], fmt, zone)
                if not second <= start < second + 1_000_000 or end - start != duration:
                    raise ValueError(f"source row {number}: reviewed boundaries disagree with timestamp or duration")
                label = row["Traffic Subtype"].strip()
                if not label or not row["Label"].strip() or not row["Traffic Type"].strip():
                    raise ValueError(f"source row {number}: incomplete author labels")
                rows.append({"label_id": f"tii-row-{number}", "capture_id": review["capture_id"].strip(),
                             "src_ip": str(ipaddress.ip_address(row["Src IP"].strip())),
                             "src_port": whole(row["Src Port"], "Src Port", 0, 65535),
                             "dst_ip": str(ipaddress.ip_address(row["Dst IP"].strip())),
                             "dst_port": whole(row["Dst Port"], "Dst Port", 0, 65535),
                             "protocol": whole(row["Protocol"], "Protocol", 0, 255),
                             "start_us": start, "end_us": end, "label": label,
                             "evidence_id": review["evidence_id"].strip(), "source_row": number,
                             "capture_sha256": review["capture_sha256"].strip().lower(),
                             "source_label": row["Label"].strip(), "source_traffic_type": row["Traffic Type"].strip(),
                             "source_timestamp": row["Timestamp"].strip()})
    if len(rows) != len(selected):
        raise ValueError("one or more reviewed source rows were not found")
    if sha256(source) != source_hash.lower():
        raise ValueError("source file changed during conversion")
    out.mkdir(parents=True)
    output = out / "label_records.csv"
    with output.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    audit = {"source_sha256": source_hash.lower(), "review_sha256": review_hash, "output_sha256": sha256(output),
             "timestamp_format": fmt, "utc_offset": offset, "rows": len(rows),
             "warning": "Capture identity, boundaries and label correctness are reviewer claims, not verified by conversion. Row numbers count data records after header. Output requires independent validation."}
    (out / "audit.json").write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
    return audit


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-zip", type=Path, required=True)
    p.add_argument("--source-sha256", required=True)
    p.add_argument("--reviews", type=Path, required=True)
    p.add_argument("--timestamp-format", required=True)
    p.add_argument("--utc-offset", required=True, help="explicit fixed offset, e.g. +04:00")
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    try:
        print(json.dumps(convert(a.source_zip, a.source_sha256, a.reviews, a.output, a.timestamp_format, a.utc_offset), indent=2))
    except (ValueError, OSError, csv.Error, zipfile.BadZipFile) as exc:
        print(f"TII conversion failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
