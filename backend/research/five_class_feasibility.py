"""Inventory provisional five-class TII associations, never training labels."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

CLASSES = ("Benign", "DoS", "DDoS", "Brute Force", "Reconnaissance")
MAPPING = {
    ("Benign", "Background", "Background"): "Benign",
    ("Benign", "Text", "Text"): "Benign",
    ("Malicious", "DoS", "DoS HTTP"): "DoS",
    ("Malicious", "DoS", "DoS MAC"): "DoS",
    ("Malicious", "Mirai", "Mirai DDoS ACK"): "DDoS",
    ("Malicious", "Mirai", "Mirai DDoS SYN"): "DDoS",
    **{("Malicious", "Bruteforce", f"Bruteforce {kind}"): "Brute Force"
       for kind in ("DNS", "FTP", "SSH", "Telnet")},
}
INFO_LABEL = ("Malicious", "Information Gathering", "Information Gathering")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def label(row: dict) -> tuple[str, str, str]:
    return tuple(row[key].strip() for key in ("Label", "Traffic Type", "Traffic Subtype"))


def summarize(source: Path, pairs: Path, summary: Path, extraction_manifest: Path) -> dict:
    totals = Counter()
    allowed = Counter()
    captures = defaultdict(set)
    allowed_captures = defaultdict(set)
    seen = set()
    with source.open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            capture = row["capture_id"].strip()
            source_label = label(row)
            count = int(row["unique_candidate_flows"])
            if not capture or count <= 0 or source_label not in MAPPING:
                raise ValueError(f"Invalid or unmapped candidate group: {row!r}")
            key = capture, source_label
            if key in seen:
                raise ValueError(f"Duplicate candidate group: {key!r}")
            seen.add(key)
            cls = MAPPING[source_label]
            totals[cls] += count
            captures[cls].add(capture)
            if capture != "mac_dos":
                allowed[cls] += count
                allowed_captures[cls].add(capture)
    if not seen:
        raise ValueError("Empty candidate table")

    audit = json.loads(summary.read_text(encoding="utf-8"))
    manifest = json.loads(extraction_manifest.read_text(encoding="utf-8"))
    info = [entry for entry in manifest["captures"]
            if Path(entry["capture"]).name == "information_gathering.pcap"]
    if len(info) != 1:
        raise ValueError("Expected exactly one information-gathering capture")
    info = info[0]
    sample_count = 0
    local_seen, published_seen = set(), set()
    with pairs.open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            local, published = int(row["local_row"]), int(row["published_row"])
            if (label(row) != INFO_LABEL or row["unique_both_sides"] != "True"
                    or local < 2 or published < 2 or local in local_seen or published in published_seen):
                raise ValueError(f"Invalid or ambiguous information-gathering association: {row!r}")
            local_seen.add(local)
            published_seen.add(published)
            sample_count += 1
    if (sample_count == 0 or sample_count != audit["local_rows"]
            or sample_count != audit["candidate_pairs"]
            or sample_count != audit["unique_both_sides_local_rows"]
            or audit["ambiguous_local_rows"] != 0 or audit["unmatched_local_rows"] != 0
            or local_seen != set(range(2, sample_count + 2))
            or sample_count > info["flow_rows"]):
        raise ValueError("Information-gathering association count or indices disagree with audit")
    totals["Reconnaissance"] = allowed["Reconnaissance"] = sample_count
    captures["Reconnaissance"].add("information_gathering")
    allowed_captures["Reconnaissance"].add("information_gathering")

    return {
        "status": "UNVERIFIED inventory only; no labels, splits or model are certified",
        "scope": "TII ten-capture audit plus separately sampled information-gathering capture",
        "input_sha256": {"candidate_groups": digest(source), "sample_pairs": digest(pairs),
                         "sample_summary": digest(summary), "extraction_manifest": digest(extraction_manifest)},
        "class_support": {
            cls: {"unverified_candidate_flows": totals[cls],
                  "captures_upper_bound": len(captures[cls]),
                  "capture_ids": sorted(captures[cls]),
                  "candidates_excluding_known_unsupported_capture": allowed[cls],
                  "captures_excluding_known_unsupported_upper_bound": len(allowed_captures[cls])}
            for cls in CLASSES},
        "reconnaissance_sample": {
            "sampling": "Every 100th prototype row from first, systematic; not necessarily representative",
            "sample_candidate_flows": sample_count, "prototype_flow_rows": info["flow_rows"],
            "unsampled_rows_with_unknown_association": info["flow_rows"] - sample_count,
            "capture_sha256_as_recorded": info["capture_sha256"],
            "prototype_flow_csv_sha256_as_recorded": info["flow_csv_sha256"],
            "sample_csv_sha256_as_recorded": audit["inputs"]["local_csv_sha256"],
            "published_zip_sha256_as_recorded": audit["inputs"]["published_zip_sha256"],
        },
        "limitations": [
            "Candidate matches omit timestamp and need independent ground-truth review.",
            "Capture counts are upper bounds and do not prove independent sessions.",
            "Only a systematic sample of information-gathering flows was matched; remaining rows have unknown associations.",
            "The known unsupported mac_dos capture is excluded from eligibility counts; this does not certify the rest.",
            "The common extractor has not been fully validated; no training performance or best class count is established.",
        ],
    }


def markdown(report: dict) -> str:
    lines = ["# Five-class feasibility: unverified TII candidate inventory", "",
             "This is an inventory, not verified labels, a split, a trained model, or proof that five classes perform best.", "",
             "| Proposed class | Candidate flows | Captures (upper bound) | Candidates excluding unsupported MAC capture | Remaining captures (upper bound) |",
             "| --- | ---: | ---: | ---: | ---: |"]
    for name, item in report["class_support"].items():
        lines.append(f"| {name} | {item['unverified_candidate_flows']:,} | {item['captures_upper_bound']} | {item['candidates_excluding_known_unsupported_capture']:,} | {item['captures_excluding_known_unsupported_upper_bound']} |")
    rec = report["reconnaissance_sample"]
    lines += ["", f"Reconnaissance is based only on {rec['sample_candidate_flows']:,} systematic sample matches from one information-gathering capture, not all {rec['prototype_flow_rows']:,} prototype rows. The other {rec['unsampled_rows_with_unknown_association']:,} rows have unknown associations. The sample is not necessarily representative.", "",
              "The ten-capture source excludes ambiguous and unmatched rows. All associations omit timestamps and remain unverified. The MAC DoS capture includes unsupported non-TCP/UDP traffic, so its 30 candidates are excluded from the later columns; that does not certify the remaining traffic or extractor.", "",
              "Capture counts are upper bounds, not evidence of independent sessions. Benign and DDoS have two captures each; after excluding MAC DoS, DoS has one and reconnaissance one. Therefore this audited subset cannot supply capture-disjoint train, validation and test sets with all five classes. Audio and other approved datasets are not represented here. No performance figures follow from this inventory.", "",
              "Reproduce using fresh output paths from the project root:", "", "```sh",
              "backend/.venv/bin/python backend/research/five_class_feasibility.py \\",
              "  --source research/tii_combined_capture_audit/candidate_source_labels.csv \\",
              "  --pairs research/tii_information_sample_audit/candidate_pairs_for_review.csv \\",
              "  --summary research/tii_information_sample_audit/summary.json \\",
              "  --extraction-manifest datasets/TII-SSRC-23/derived/cicflowmeter_prototype/manifest.json \\",
              "  --json /private/tmp/five-class-feasibility.json \\",
              "  --markdown /private/tmp/five-class-feasibility.md", "```", ""]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "pairs", "summary", "extraction-manifest", "json", "markdown"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    args = parser.parse_args()
    report = summarize(args.source, args.pairs, args.summary, args.extraction_manifest)
    for path, contents in ((args.json, json.dumps(report, indent=2) + "\n"), (args.markdown, markdown(report))):
        with path.open("x", encoding="utf-8") as handle:
            handle.write(contents)


if __name__ == "__main__":
    main()
