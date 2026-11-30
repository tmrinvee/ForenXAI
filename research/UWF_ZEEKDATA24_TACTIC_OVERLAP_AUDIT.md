# UWF-ZeekData24 publisher-label and PCAP availability audit

This audit locates publisher label metadata relevant to the proposed study. It does **not** create or verify nine-class training labels and does not establish packet-level identity. Preserve the records as metadata; do not train on them as regenerated CICFlowMeter features.

## Sources and integrity

* Publisher's [dataset index](https://datasets.uwf.edu/data/UWF-ZeekData24/) currently lists only `csv/` and `parquet/`. The [general portal](https://datasets.uwf.edu/) mentions PCAP and parquet data in general, but no PCAP was located in the UWF-ZeekData24 index. The [dataset descriptor](https://www.mdpi.com/2306-5729/10/5/59) points to the same portal and describes the dataset license as CC-BY. This finding does not prove the university has not made PCAPs available elsewhere.
* Publisher's [2024-03-17–24 weekly parquet](https://datasets.uwf.edu/data/UWF-ZeekData24/parquet/2024-03-17%20-%202024-03-24/part-00000-5f556208-a1fc-40a1-9cc2-a4e24c76aeb3-c000.snappy.parquet) was saved as `datasets/UWF-ZeekData24/2024-03-17_week.published.snappy.parquet`. Local size **27,802,118 bytes**, SHA-256 **97dda852f7240375ec76afcfc96964b4edcda3516ebc0f45a9cd92ae60319f63**. Publisher directory listed the same size; no publisher hash was found. All 378,821 records were successfully decoded using PyArrow 26.0.1. This checks transfer consistency and readability, not the authors' labeling.
* Publisher's [tactic metrics](https://datasets.uwf.edu/data/UWF-ZeekData24/parquet/_parquet_tactic_metrics_/part-00000-96b98da6-0c8b-4f3f-b73d-484cff64125e-c000.csv) were saved as `datasets/UWF-ZeekData24/tactic_metrics_publisher.csv`, local SHA-256 **1af82855a5355bf28dfa5b6109131733268e6523aa644622ad25dc32483f48e4**. Their five attack weeks report 50, 30, 188, 268 and 23 exfiltration-labeled *records* respectively (559 in total). They are not independent PCAP counts.

## Schema and results for the acquired week

The parquet schema is: `community_id`, `conn_state`, `duration`, `history`, `src_ip_zeek`, `src_port_zeek`, `dest_ip_zeek`, `dest_port_zeek`, `local_orig`, `local_resp`, `missed_bytes`, `orig_bytes`, `orig_ip_bytes`, `orig_pkts`, `proto`, `resp_bytes`, `resp_ip_bytes`, `resp_pkts`, `service`, `ts`, `uid`, `datetime`, `label_tactic`, `label_technique`, `label_binary`, `label_cve`. These are publisher Zeek features and labels, not common CICFlowMeter output. The file has 378,821 rows; publisher `label_tactic` counts are Credential Access 341,945, Reconnaissance 24,233, Initial Access 4,602, Defense Evasion 2,591, Persistence 2,591, Privilege Escalation 2,591 and Exfiltration 268.

All 268 Exfiltration rows have distinct non-null UIDs, `label_technique=T1048`, and `label_binary=True`. The same UIDs also appear on **268** rows for each of Defense Evasion, Initial Access, Persistence and Privilege Escalation, and on **64** Reconnaissance rows. A comparison of the resulting 1,136 same-UID pairs found no differences in any of the 22 non-label fields, including the timestamps and five-tuples. These are overlapping publisher tactic assignments for records with matching connection fields; they cannot be presumed mutually exclusive classes. The match does not establish packet-level identity, and none of these overlaps validates the labels themselves.

## Method and reproduction

The script selects publisher `label_tactic == 'Exfiltration'`; collects non-null, nonempty UIDs in that subset; and counts all rows with those UIDs and a different tactic, separately counting distinct matched UIDs per tactic. When exfiltration UIDs are unique, it joins the rows by UID and compares each non-label field, treating paired missing values as equal. No other datasets, PCAP labels, or arbitrary precedence mappings are used. JSON output is [UWF_ZEEKDATA24_TACTIC_OVERLAP_AUDIT.json](UWF_ZEEKDATA24_TACTIC_OVERLAP_AUDIT.json).

With pandas and PyArrow installed, run from the project root:

```sh
backend/.venv/bin/python backend/research/audit_uwf_multitactic.py \
  datasets/UWF-ZeekData24/2024-03-17_week.published.snappy.parquet \
  /private/tmp/uwf_tactic_overlap.json
```

To use this dataset under the study's PCAP-only requirement, obtain the corresponding original PCAPs and an independently checked association of each relevant publisher record to re-extracted flows. Decide and document how to handle overlapping tactics before model evaluation; preserve ambiguous records or explicitly exclude them rather than silently assigning whichever class seems convenient. Validate splits by capture/collection group and do not claim independent test evidence from the same sessions.
