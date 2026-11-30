import csv
import importlib.util
import json
import sys
from pathlib import Path

import pytest

MODULE_PATH = Path(__file__).resolve().parents[1] / "research" / "associate_labeled_flows.py"
spec = importlib.util.spec_from_file_location("associate_labeled_flows", MODULE_PATH)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

COMMON = {"capture_id": "case-1", "src_ip": "192.0.2.1", "src_port": "1234",
          "dst_ip": "198.51.100.2", "dst_port": "80", "protocol": "6", "start_us": "100", "end_us": "200"}


def write(path, fields, rows):
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def flow(identifier, **changes):
    return {"flow_id": identifier, **COMMON, **changes}


def label(identifier, **changes):
    return {"label_id": identifier, **COMMON, "label": "DDoS", "evidence_id": "label-source-1", **changes}


def run(tmp_path, flows, labels, max_edges=1_000_000):
    flow_path, label_path = tmp_path / "flows.csv", tmp_path / "labels.csv"
    write(flow_path, module.FLOW_REQUIRED, flows)
    write(label_path, module.LABEL_REQUIRED, labels)
    summary = module.write_results(flow_path, label_path, tmp_path / "out", max_edges)
    with (tmp_path / "out" / "flows.csv").open(newline="") as stream:
        results = list(csv.DictReader(stream))
    with (tmp_path / "out" / "label_audit.csv").open(newline="") as stream:
        audit = list(csv.DictReader(stream))
    return summary, results, audit


def test_reverse_direction_and_touching_interval_match(tmp_path):
    summary, results, audit = run(tmp_path, [flow("f")], [label("l", src_ip=COMMON["dst_ip"], src_port="80", dst_ip=COMMON["src_ip"], dst_port="1234", protocol="TCP", start_us="200", end_us="220")])
    assert summary["candidate_edges"] == 1
    assert results[0]["association_label"] == "DDoS"
    assert results[0]["association_status"] == audit[0]["association_status"] == "matched"
    assert results[0]["association_evidence_id"] == "label-source-1"


def test_no_cross_capture_protocol_or_interval_match(tmp_path):
    flows = [flow("f")]
    labels = [label("other-capture", capture_id="case-2"), label("udp", protocol="17"), label("outside", start_us="201", end_us="300")]
    summary, results, audit = run(tmp_path, flows, labels)
    assert results[0]["association_status"] == "unmatched"
    assert results[0]["association_label"] == ""
    assert all(row["association_status"] == "unmatched" for row in audit)
    assert summary["candidate_edges"] == 0


def test_multiple_label_candidates_are_ambiguous_even_same_class(tmp_path):
    _, results, audit = run(tmp_path, [flow("f")], [label("l1"), label("l2")])
    assert results[0]["association_status"] == "ambiguous"
    assert results[0]["association_label"] == ""
    assert json.loads(results[0]["association_candidate_label_ids"]) == ["l1", "l2"]
    assert all(row["association_status"] == "ambiguous" for row in audit)


def test_ground_truth_reused_by_two_flows_is_ambiguous(tmp_path):
    _, results, audit = run(tmp_path, [flow("f1"), flow("f2")], [label("l")])
    assert all(row["association_status"] == "ambiguous" and not row["association_label"] for row in results)
    assert audit[0]["association_status"] == "ambiguous"


def test_ip_normalization_and_zero_duration(tmp_path):
    f = flow("f", src_ip="2001:0db8:0:0::1", dst_ip="2001:db8::2", start_us="100", end_us="100")
    l = label("l", src_ip="2001:db8::1", dst_ip="2001:0db8::2", start_us="100", end_us="100")
    _, results, _ = run(tmp_path, [f], [l])
    assert results[0]["association_status"] == "matched"


@pytest.mark.parametrize("change", [{"src_ip": "not-an-ip"}, {"src_port": "65536"}, {"protocol": "999"}, {"start_us": "1.0"}, {"start_us": "201"}, {"capture_id": ""}])
def test_invalid_input_fails_closed(tmp_path, change):
    with pytest.raises(ValueError):
        run(tmp_path, [flow("f", **change)], [label("l")])
    assert not (tmp_path / "out").exists()


def test_duplicate_ids_and_missing_provenance_rejected(tmp_path):
    with pytest.raises(ValueError, match="unique"):
        run(tmp_path, [flow("f"), flow("f")], [label("l")])
    with pytest.raises(ValueError, match="evidence_id"):
        run(tmp_path, [flow("f")], [label("l", evidence_id="")])


def test_edge_limit_fails_without_output(tmp_path):
    with pytest.raises(ValueError, match="candidate limit"):
        run(tmp_path, [flow("f")], [label("l1"), label("l2")], max_edges=1)
    assert not (tmp_path / "out").exists()


def test_refuses_to_overwrite_directory(tmp_path):
    run(tmp_path, [flow("f")], [label("l")])
    with pytest.raises(ValueError, match="already exists"):
        module.write_results(tmp_path / "flows.csv", tmp_path / "labels.csv", tmp_path / "out")


def test_sweep_matches_brute_force_for_small_random_cases(tmp_path):
    import random
    rng = random.Random(18)
    flow_rows = [flow(f"f{i}", start_us=str(s), end_us=str(s + rng.randrange(4))) for i, s in enumerate(rng.randrange(12) for _ in range(30))]
    label_rows = [label(f"l{i}", start_us=str(s), end_us=str(s + rng.randrange(4))) for i, s in enumerate(rng.randrange(12) for _ in range(20))]
    summary, results, _ = run(tmp_path, flow_rows, label_rows)
    expected = {f["flow_id"]: sorted(l["label_id"] for l in label_rows if int(f["start_us"]) <= int(l["end_us"]) and int(l["start_us"]) <= int(f["end_us"])) for f in flow_rows}
    assert summary["candidate_edges"] == sum(map(len, expected.values()))
    for result in results:
        assert json.loads(result["association_candidate_label_ids"]) == expected[result["flow_id"]]
