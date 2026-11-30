#!/usr/bin/env python3
"""Inventory the six selected datasets without training or changing evidence."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

DATASETS = {
    "TII-SSRC-23": "training", "UWF-ZeekData24": "training",
    "TON_IoT": "training", "NetsLab-5GORAN-IDD-v2": "training",
    "Unraveled": "external testing", "HIKARI-2021": "external testing",
}
CAPTURE_SUFFIXES = {".pcap", ".pcapng", ".cap"}


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def read_object(path: Path | None, label: str, errors: list[str]) -> dict:
    if not path:
        errors.append(f"{label} is required")
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("must be a JSON object")
        return value
    except (OSError, ValueError) as exc:
        errors.append(f"{label} cannot be read: {exc}")
        return {}


def input_file(root: Path, name: object) -> Path | None:
    """Resolve a relative path without letting manifests point outside a dataset."""
    if not isinstance(name, str) or not name.strip():
        return None
    path = Path(name)
    if path.is_absolute():
        return None
    candidate = (root / path).resolve()
    if not candidate.is_relative_to(root.resolve()) or not candidate.is_file():
        return None
    return candidate


def inspect(root: Path, manifest_path: Path | None, config_path: Path | None,
            hash_captures: bool = False) -> dict:
    errors: list[str] = []
    manifest = read_object(manifest_path, "ground-truth manifest", errors)
    config = read_object(config_path, "extractor configuration", errors)
    dataset_map = manifest.get("datasets", {})
    if not isinstance(dataset_map, dict):
        errors.append("ground-truth manifest datasets must be an object")
        dataset_map = {}
    extra = sorted(set(dataset_map) - set(DATASETS))
    if extra:
        errors.append("unapproved datasets in manifest: " + ", ".join(extra))
    for field in ("name", "version", "executable", "sha256"):
        if not isinstance(config.get(field), str) or not config[field].strip():
            errors.append(f"extractor configuration requires nonempty {field}")
    if not isinstance(config.get("arguments"), list) or not all(isinstance(x, str) for x in config["arguments"]):
        errors.append("extractor configuration requires arguments as a list of strings")
    if not isinstance(config.get("settings"), dict) or not config["settings"]:
        errors.append("extractor configuration requires nonempty settings object")
    exe = Path(config.get("executable", "")) if isinstance(config.get("executable"), str) else Path("")
    if not exe.is_absolute() and config_path:
        exe = config_path.parent / exe
    if not exe.is_file():
        errors.append("extractor executable is missing or is not a file")
    elif isinstance(config.get("sha256"), str) and digest(exe).lower() != config["sha256"].lower():
        errors.append("extractor executable SHA-256 does not match configuration")

    entries = {}
    for name, role in DATASETS.items():
        folder = root / name
        captures = sorted(p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in CAPTURE_SUFFIXES) if folder.is_dir() else []
        item_errors = []
        if not captures:
            item_errors.append("no uncompressed PCAP/PCAPNG/CAP files found")
        records = dataset_map.get(name)
        if not isinstance(records, list) or not records:
            item_errors.append("ground-truth manifest needs at least one capture entry")
            records = []
        manifest_captures: set[Path] = set()
        for i, record in enumerate(records):
            if not isinstance(record, dict):
                item_errors.append(f"entry {i + 1}: expected object")
                continue
            capture = input_file(folder, record.get("capture"))
            labels = input_file(folder, record.get("labels"))
            if capture is None or capture.suffix.lower() not in CAPTURE_SUFFIXES:
                item_errors.append(f"entry {i + 1}: capture missing, outside dataset, or unsupported")
            elif capture in manifest_captures:
                item_errors.append(f"entry {i + 1}: duplicate capture")
            else:
                manifest_captures.add(capture)
            if labels is None:
                item_errors.append(f"entry {i + 1}: labels file missing or outside dataset")
            elif labels == capture or labels.stat().st_size == 0:
                item_errors.append(f"entry {i + 1}: labels must be a nonempty separate file")
            if not isinstance(record.get("mapping_method"), str) or not record["mapping_method"].strip():
                item_errors.append(f"entry {i + 1}: mapping_method is required")
        discovered = {p.resolve() for p in captures}
        if discovered - manifest_captures:
            item_errors.append(f"{len(discovered - manifest_captures)} capture(s) lack manifest entries")
        file_info = []
        for p in captures:
            info = {"path": str(p.relative_to(folder)), "bytes": p.stat().st_size}
            if info["bytes"] == 0:
                item_errors.append(f"empty capture: {info['path']}")
            if hash_captures:
                info["sha256"] = digest(p)
            file_info.append(info)
        entries[name] = {"role": role, "capture_count": len(captures), "captures": file_info,
                         "input_checks_passed": not item_errors, "issues": item_errors}
    return {"dataset_root": str(root.resolve()), "global_issues": errors,
            "datasets": entries,
            "inputs_ready_for_manual_review": not errors and all(x["input_checks_passed"] for x in entries.values()),
            "warning": "File presence and hashes do not verify packet decoding, labels, capture independence, mapping correctness, feature parity, or suitability for evaluation. Manual validation remains required."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("datasets"), help="directory containing six dataset folders")
    parser.add_argument("--manifest", type=Path, help="ground-truth manifest JSON")
    parser.add_argument("--extractor-config", type=Path, help="fixed extractor configuration JSON")
    parser.add_argument("--sha256", action="store_true", help="hash each discovered capture; may be slow")
    parser.add_argument("--output", type=Path, help="write report JSON here as well as printing it")
    args = parser.parse_args()
    result = inspect(args.root, args.manifest, args.extractor_config, args.sha256)
    serialized = json.dumps(result, indent=2) + "\n"
    print(serialized, end="")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(serialized, encoding="utf-8")
    return 0 if result["inputs_ready_for_manual_review"] else 1


if __name__ == "__main__":
    sys.exit(main())
