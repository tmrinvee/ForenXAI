"""Audit whether a labeled NetsLab CSV can be joined using a five-tuple.

This examines publisher-provided labels; it does not validate them or assign
labels to packets. A unique tuple alone is not a validated capture association.
"""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path

KEY_FIELDS = ("src_ip", "src_port", "dst_ip", "dst_port", "proto")


def key(row):
    return tuple(row[field] for field in KEY_FIELDS)


def audit(path, category, attack_type):
    targets = set()
    target_rows = 0
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    with path.open(newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        columns = reader.fieldnames
        needed = set(KEY_FIELDS) | {"attack_category", "attack_type"}
        if not columns or not needed.issubset(columns):
            raise ValueError("CSV lacks required endpoint or label columns")
        for row in reader:
            if (row["attack_category"], row["attack_type"]) == (category, attack_type):
                targets.add(key(row))
                target_rows += 1
    occurrences = Counter()
    categories = defaultdict(set)
    target_counts = Counter()
    total_rows = 0
    with path.open(newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            total_rows += 1
            item = key(row)
            if item in targets:
                label = (row["attack_category"], row["attack_type"])
                occurrences[item] += 1
                categories[item].add(label)
                if label == (category, attack_type):
                    target_counts[item] += 1
    return {
        "source_path": str(path),
        "source_sha256": digest.hexdigest(),
        "row_count": total_rows,
        "source_columns": columns,
        "source_scenario": {"attack_category": category, "attack_type": attack_type},
        "source_scenario_row_count": target_rows,
        "directed_tuple_fields": list(KEY_FIELDS),
        "distinct_scenario_tuples": len(targets),
        "scenario_tuples_repeated_in_any_label": sum(v > 1 for v in occurrences.values()),
        "scenario_tuples_with_multiple_source_labels": sum(len(v) > 1 for v in categories.values()),
        "scenario_rows_on_multi_label_tuples": sum(target_counts[k] for k in targets if len(categories[k]) > 1),
        "all_rows_on_scenario_tuples": sum(occurrences.values()),
        "warning": "Published CSV labels are not independently verified. No capture or timestamp was used. Unique tuple matches are not proof of a correct PCAP-to-label association."
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path)
    parser.add_argument("--category", required=True)
    parser.add_argument("--attack-type", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.csv_path, args.category, args.attack_type)
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
