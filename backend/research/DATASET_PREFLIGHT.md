# Preflight inventory for the six selected datasets

Run from the project root:

```bash
python3 backend/research/dataset_preflight.py --root datasets --manifest research/ground_truth_manifest.json --extractor-config research/extractor_config.json --sha256 --output research/dataset_inventory.json
```

The script only inventories uncompressed `.pcap`, `.pcapng`, and `.cap` files in the six named folders and checks that required manifest and configuration entries exist. `--sha256` streams all captures and may take significant time. It prints JSON; `--output` optionally saves a copy. It exits 0 only if the inventory is ready for manual review, otherwise 1. It does not train models, execute an extractor, validate labels, or alter dataset files. Compressed PCAP archives are not inspected; unpack them separately before inventory.

Create a manifest JSON with the six exact dataset directory names as keys under `datasets`. Each key needs one record for every capture. Capture and label paths must be relative to that dataset's own directory. For example (repeat for all six datasets):

```json
{"datasets": {"TII-SSRC-23": [{"capture": "captures/example.pcap", "labels": "labels/example.csv", "mapping_method": "document the actual 5-tuple, timestamp, direction, and tolerance mapping"}]}}
```

Create one extractor configuration JSON. The extractor path is absolute or relative to the config file; `sha256` is the lowercase SHA-256 of that exact executable or JAR. Record command arguments and all relevant fixed settings, versions and units. For example (illustrative only; replace values with a real tested configuration):

```json
{"name": "CICFlowMeter", "version": "exact version and commit", "executable": "/absolute/path/to/extractor.jar", "sha256": "replace-with-actual-sha256", "arguments": ["{input}", "{output}"], "settings": {"flow_timeout": "record exact value and units", "activity_timeout": "record exact value and units", "direction": "record actual rule"}}
```

**Passing only means the listed files and basic configuration fields exist and the extractor hash matches.** It does not validate that the capture or executable is usable, that labels are correct, that the label mapping works, that training and test captures are independent, or that desktop extraction has the same semantics. Verify those separately before training or performance claims. This check intentionally does not use TRUSTLab, current app models, CSV-derived measurements, or synthetic PCAPs.

## Extract a single verified capture

After selecting and validating the common extractor, use `extract_capture.py` to run one capture from an approved dataset folder. This script requires the source SHA-256, verifies the configured extractor and optional runtime hashes, writes logs and a result manifest to a new run directory, checks that the input capture is unchanged, and hashes generated CSVs. Its output directory must not already exist or be inside `datasets/`.

```bash
backend/.venv/bin/python backend/research/extract_capture.py \
  --capture datasets/TII-SSRC-23/captures/example.pcap \
  --capture-sha256 REPLACE_WITH_CAPTURE_SHA256 \
  --config research/extractor_config.json \
  --run-dir backend/research/runs/example_extraction
```

The existing config format is supported for direct executables. For an extractor JAR, add a `runtime` object with the Java executable `path` and `sha256` (and `version`), and include the `{extractor}` placeholder in `arguments`, for example `["-jar", "{extractor}", "{input}", "{output}"]`. `{output}` is an empty directory. Arguments are passed directly without a shell. The configured command must match the specific, validated CICFlowMeter build. A successful process and nonempty CSV are only an execution check; verify flow semantics, label mapping, exclusions and capture splits separately. HIKARI-2021 and Unraveled are external test sources: do not inspect their performance or tune the model with their labels.
