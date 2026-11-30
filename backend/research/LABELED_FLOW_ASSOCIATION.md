# Conservative flow-to-label association

This tool is an adapter-neutral **matching step**, not a dataset downloader, CICFlowMeter, or a labeling source. It consumes capture flows and separately sourced, already normalized label records. It neither invents labels from filenames nor makes claims that matching establishes correctness. None of the six dataset-specific format conversions or ground-truth mappings is supplied by this tool. They must be documented and validated against each dataset's actual ground truth before use. The required PCAPs and labels are not all available locally as of the current inventory.

## Input CSV contract

Provide UTF-8 CSVs with exact header names. `flows.csv` requires `flow_id`, `capture_id`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `start_us`, `end_us`. It may also contain any extracted feature columns; these are preserved. `labels.csv` requires `label_id`, those same common columns, `label`, and `evidence_id`. Extra columns are preserved in the label audit. IDs must be nonempty and unique within their file; labels and evidence IDs must be nonempty. Columns prefixed `association_` are reserved.

- `capture_id` identifies the **same specific capture in both inputs** and is globally unique across datasets, e.g. an assigned dataset-qualified capture ID documented in a provenance manifest. Two different captures must not reuse it. A capture ID is a join scope, not a label.
- IPs are IPv4 or IPv6 addresses; ports are integers 0–65535; protocol is the IP protocol number 0–255 or `TCP`/`UDP`. The endpoints are compared without direction. For protocols without ports, use a documented convention only after validating its suitability; a zero port is not automatically evidence of a portless protocol.
- `start_us` and `end_us` are signed integer Unix-epoch **microseconds** representing UTC intervals, in the same clock reference on both sides; end must not precede start. The converter must explicitly document and verify units, timestamp timezone, clock shifts, PCAP capture boundaries, and any rounding. This tool applies **zero tolerance**, with inclusive endpoints: touching intervals overlap. A point event is represented by equal start and end. It does not calculate intervals from CICFlowMeter columns.
- `label` is the label explicitly supported by the source. `evidence_id` identifies a traceable record in a separate ground-truth/provenance manifest. An evidence ID is not independently verified by this script. Class remapping must be separately documented and never silently inferred.

Example schema only—these examples do not correspond to real evidence:

```csv
flow_id,capture_id,src_ip,src_port,dst_ip,dst_port,protocol,start_us,end_us,feature_a
f1,example:cap1,192.0.2.1,52100,198.51.100.2,443,6,1700000000000000,1700000001000000,12
```

```csv
label_id,capture_id,src_ip,src_port,dst_ip,dst_port,protocol,start_us,end_us,label,evidence_id
l1,example:cap1,198.51.100.2,443,192.0.2.1,52100,TCP,1700000000000000,1700000001000000,ExampleClass,example:ground-truth:1
```

## Run

From the project root:

```sh
python3 backend/research/associate_labeled_flows.py \
  --flows path/to/normalized_flows.csv \
  --labels path/to/normalized_ground_truth.csv \
  --output path/to/new-association-output
```

The output directory must not already exist. Inputs are hashed before and after reading; a change causes a failure. Invalid rows and duplicate identifiers fail the entire input. The default cap on candidate edges is one million; exceeding it fails rather than silently truncating candidates. Increase `--max-edges` only after reviewing broad or duplicated intervals and memory requirements. Processing uses memory proportional to input rows and candidate links; large datasets should be partitioned by verified capture and checked that every capture is included once.

## Match and review policy

For each flow and label, the tool requires matching capture ID, IP protocol, the same pair of IP-and-port endpoints in either direction, and at least one instant of interval overlap. A candidate becomes `matched` **only if both records have exactly one candidate**. Multiple candidates on either side are `ambiguous`, even when their text labels agree; zero candidates are `unmatched`. No label is assigned to ambiguous or unmatched flows. This conservative rule may reject valid one-to-many/split flow mappings; investigate those separately rather than relaxing it without a verified protocol.

Outputs:

- `flows.csv`: original flow columns plus `association_status`, `association_label`, `association_label_id`, `association_evidence_id`, and JSON `association_candidate_label_ids`. Train/evaluate only with explicitly reviewed `matched` rows; do not use any pre-existing unverified label column.
- `label_audit.csv`: every normalized label and candidate flow IDs, including unmatched and ambiguous labels.
- `summary.json`: source file paths and SHA-256 hashes, status counts on each side, candidate count, and rule. The presence of a completed summary does not validate labels, clock alignment, capture provenance, or feature semantics. Retain and review the original sources and conversion manifests too.

The rule is necessary but **not sufficient** to establish the correct packet-to-flow labels, especially for reused 5-tuples, NAT, flow timeouts, clocks, mirrored traffic, long-duration annotations, or overlapping attacks. Review mapping and systematic errors against independently established packet-level ground truth, report unmatched/ambiguous and incorrect associations, and keep external-test captures separated before model selection. HIKARI and Unraveled should remain external-test datasets as specified in the study protocol.
