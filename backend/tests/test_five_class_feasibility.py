from pathlib import Path

import pytest

from research.five_class_feasibility import markdown, summarize

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "research/tii_combined_capture_audit/candidate_source_labels.csv"
PAIRS = ROOT / "research/tii_information_sample_audit/candidate_pairs_for_review.csv"
SUMMARY = ROOT / "research/tii_information_sample_audit/summary.json"
MANIFEST = ROOT / "datasets/TII-SSRC-23/derived/cicflowmeter_prototype/manifest.json"


def test_candidate_counts_distinguish_sample_and_unsupported_capture():
    result = summarize(SOURCE, PAIRS, SUMMARY, MANIFEST)
    support = result["class_support"]
    assert [support[c]["unverified_candidate_flows"] for c in support] == [241, 82288, 17989, 34544, 10384]
    assert support["DoS"]["candidates_excluding_known_unsupported_capture"] == 82258
    assert support["DoS"]["captures_excluding_known_unsupported_upper_bound"] == 1
    assert support["Reconnaissance"]["captures_upper_bound"] == 1
    assert result["reconnaissance_sample"]["unsampled_rows_with_unknown_association"] == 1028009
    assert "not verified labels" in markdown(result)


def test_unknown_labels_refuse_silent_conversion(tmp_path):
    source = tmp_path / "source.csv"
    source.write_text("capture_id,Label,Traffic Type,Traffic Subtype,unique_candidate_flows\n"
                      "other,Malicious,Unknown,Unknown,9\n")
    with pytest.raises(ValueError, match="unmapped"):
        summarize(source, PAIRS, SUMMARY, MANIFEST)


def test_ambiguous_sample_never_counts_as_candidate(tmp_path):
    lines = PAIRS.read_text().splitlines()
    lines[1] = lines[1].replace(",True", ",False")
    pairs = tmp_path / "pairs.csv"
    pairs.write_text("\n".join(lines) + "\n")
    with pytest.raises(ValueError, match="ambiguous"):
        summarize(SOURCE, pairs, SUMMARY, MANIFEST)


def test_duplicate_sample_cannot_inflate_coverage(tmp_path):
    lines = PAIRS.read_text().splitlines()
    lines[2] = lines[1]
    pairs = tmp_path / "pairs.csv"
    pairs.write_text("\n".join(lines) + "\n")
    with pytest.raises(ValueError, match="ambiguous"):
        summarize(SOURCE, pairs, SUMMARY, MANIFEST)


def test_incomplete_sample_cannot_claim_original_count(tmp_path):
    lines = PAIRS.read_text().splitlines()
    pairs = tmp_path / "pairs.csv"
    pairs.write_text("\n".join(lines[:-1]) + "\n")
    with pytest.raises(ValueError, match="count or indices"):
        summarize(SOURCE, pairs, SUMMARY, MANIFEST)
