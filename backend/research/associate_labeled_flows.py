#!/usr/bin/env python3
"""Conservatively associate normalized capture flows with documented label records."""
from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

COMMON = ("capture_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "start_us", "end_us")
FLOW_REQUIRED = ("flow_id",) + COMMON
LABEL_REQUIRED = ("label_id",) + COMMON + ("label", "evidence_id")
PREFIX = "association_"


@dataclass(frozen=True)
class Record:
    identifier: str
    key: tuple
    start: int
    end: int
    raw: dict[str, str]


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def integer(value: str, field: str) -> int:
    value = value.strip()
    if not value or not value.lstrip("-").isdigit():
        raise ValueError(f"{field}: expected integer, got {value!r}")
    return int(value)


def protocol(value: str) -> int:
    value = value.strip().lower()
    known = {"tcp": 6, "udp": 17}
    number = known[value] if value in known else integer(value, "protocol")
    if not 0 <= number <= 255:
        raise ValueError("protocol: expected an IP protocol number from 0 to 255")
    return number


def read_records(path: Path, kind: str) -> tuple[list[str], list[Record], str]:
    required = FLOW_REQUIRED if kind == "flow" else LABEL_REQUIRED
    id_field = "flow_id" if kind == "flow" else "label_id"
    before = digest(path)
    records = []
    identifiers = set()
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        headers = reader.fieldnames or []
        if not headers or len(headers) != len(set(headers)):
            raise ValueError(f"{path}: missing or duplicate column names")
        if any(h.startswith(PREFIX) for h in headers):
            raise ValueError(f"{path}: column names beginning {PREFIX!r} are reserved")
        missing = set(required) - set(headers)
        if missing:
            raise ValueError(f"{path}: missing required columns: {', '.join(sorted(missing))}")
        for line, row in enumerate(reader, start=2):
            try:
                if None in row or any(v is None for v in row.values()):
                    raise ValueError("wrong number of CSV columns")
                identifier = row[id_field].strip()
                if not identifier or identifier in identifiers:
                    raise ValueError(f"{id_field} must be nonempty and unique")
                identifiers.add(identifier)
                capture = row["capture_id"].strip()
                if not capture:
                    raise ValueError("capture_id must not be empty")
                if kind == "label" and (not row["label"].strip() or not row["evidence_id"].strip()):
                    raise ValueError("label and evidence_id must not be empty")
                a = (str(ipaddress.ip_address(row["src_ip"].strip())), integer(row["src_port"], "src_port"))
                b = (str(ipaddress.ip_address(row["dst_ip"].strip())), integer(row["dst_port"], "dst_port"))
                if not 0 <= a[1] <= 65535 or not 0 <= b[1] <= 65535:
                    raise ValueError("ports must be between 0 and 65535")
                start, end = integer(row["start_us"], "start_us"), integer(row["end_us"], "end_us")
                if end < start:
                    raise ValueError("end_us must be at least start_us")
                key = (capture, protocol(row["protocol"]), *sorted((a, b)))
                records.append(Record(identifier, key, start, end, row))
            except ValueError as exc:
                raise ValueError(f"{path}:{line}: {exc}") from exc
    after = digest(path)
    if before != after:
        raise ValueError(f"{path}: input changed while reading")
    return headers, records, before


def associate(flows: list[Record], labels: list[Record], max_edges: int = 1_000_000):
    """Find all inclusive interval overlaps and accept only one-to-one links."""
    if max_edges < 1:
        raise ValueError("max_edges must be positive")
    groups = defaultdict(lambda: ([], []))
    for i, item in enumerate(flows):
        groups[item.key][0].append(i)
    for i, item in enumerate(labels):
        groups[item.key][1].append(i)
    flow_edges = [[] for _ in flows]
    label_edges = [[] for _ in labels]
    edges = 0
    for flow_ids, label_ids in groups.values():
        if not flow_ids or not label_ids:
            continue
        events = []
        for side, indices, items in ((0, flow_ids, flows), (1, label_ids, labels)):
            for index in indices:
                item = items[index]
                # Starts precede ends at the same instant, so touching intervals overlap.
                events.append((item.start, 0, side, index))
                events.append((item.end, 1, side, index))
        active = (set(), set())
        for _, ending, side, index in sorted(events):
            if ending:
                active[side].remove(index)
                continue
            for other in active[1 - side]:
                fi, li = (index, other) if side == 0 else (other, index)
                edges += 1
                if edges > max_edges:
                    raise ValueError(f"candidate limit ({max_edges}) exceeded; inspect overly broad intervals or explicitly raise --max-edges")
                flow_edges[fi].append(li)
                label_edges[li].append(fi)
            active[side].add(index)
    return flow_edges, label_edges


def write_results(flow_path: Path, label_path: Path, output: Path, max_edges: int = 1_000_000) -> dict:
    if output.exists():
        raise ValueError(f"output path already exists: {output}; choose a new directory")
    flow_fields, flows, flow_hash = read_records(flow_path, "flow")
    label_fields, labels, label_hash = read_records(label_path, "label")
    f_edges, l_edges = associate(flows, labels, max_edges)
    f_counts, l_counts = Counter(), Counter()
    output.mkdir(parents=True, exist_ok=False)
    with (output / "flows.csv").open("w", newline="", encoding="utf-8") as stream:
        fields = flow_fields + [PREFIX + x for x in ("status", "label", "label_id", "evidence_id", "candidate_label_ids")]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for i, flow in enumerate(flows):
            links = f_edges[i]
            status = "unmatched" if not links else "matched" if len(links) == 1 and len(l_edges[links[0]]) == 1 else "ambiguous"
            f_counts[status] += 1
            label = labels[links[0]] if status == "matched" else None
            writer.writerow({**flow.raw, PREFIX + "status": status,
                             PREFIX + "label": label.raw["label"] if label else "",
                             PREFIX + "label_id": label.identifier if label else "",
                             PREFIX + "evidence_id": label.raw["evidence_id"] if label else "",
                             PREFIX + "candidate_label_ids": json.dumps(sorted(labels[x].identifier for x in links))})
    with (output / "label_audit.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=label_fields + [PREFIX + "status", PREFIX + "candidate_flow_ids"])
        writer.writeheader()
        for i, label in enumerate(labels):
            links = l_edges[i]
            status = "unmatched" if not links else "matched" if len(links) == 1 and len(f_edges[links[0]]) == 1 else "ambiguous"
            l_counts[status] += 1
            writer.writerow({**label.raw, PREFIX + "status": status,
                             PREFIX + "candidate_flow_ids": json.dumps(sorted(flows[x].identifier for x in links))})
    summary = {"policy": "same capture, direction-insensitive five tuple, inclusive exact interval overlap; accept only one-to-one",
               "flows": {"path": str(flow_path.resolve()), "sha256": flow_hash, "rows": len(flows), "statuses": dict(sorted(f_counts.items()))},
               "labels": {"path": str(label_path.resolve()), "sha256": label_hash, "rows": len(labels), "statuses": dict(sorted(l_counts.items()))},
               "candidate_edges": sum(map(len, f_edges)), "max_edges": max_edges,
               "warning": "Matching does not establish label correctness or capture independence. Ambiguous and unmatched rows carry no assigned labels."}
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flows", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new output directory; never overwrites existing files")
    parser.add_argument("--max-edges", type=int, default=1_000_000, help="maximum candidate links before stopping")
    args = parser.parse_args()
    try:
        summary = write_results(args.flows, args.labels, args.output, args.max_edges)
    except (ValueError, OSError, csv.Error) as exc:
        print(f"Association failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
