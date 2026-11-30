import csv
import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research'))
from prepare_tii_information_tcp_linkage import prepare
from audit_tii_tcp_packet_linkage import sha256


def inputs(root):
    capture = root / 'information_gathering.pcap'; capture.write_bytes(b'fake capture bytes')
    flows = root / 'flows.csv'
    names = ['Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol']
    with flows.open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=names); w.writeheader()
        for i in range(101):
            # Row 0 is a sample. Row 1 reuses its tuple but is NOT sampled.
            w.writerow({'Src IP': '192.0.2.1', 'Src Port': 1000 if i == 1 else 1000 + i,
                        'Dst IP': '198.51.100.2', 'Dst Port': 80, 'Protocol': 6})
    pairs = root / 'pairs.csv'
    labels = ['local_row', 'published_row', 'Label', 'Traffic Type', 'Traffic Subtype', 'unique_both_sides']
    with pairs.open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=labels); w.writeheader()
        for row in [2, 3]:
            w.writerow(dict(zip(labels, [row, 200 + row, 'Malicious', 'Information Gathering', 'Information Gathering', 'True'])))
    with flows.open('rb') as f:
        lines = f.readlines()
    sample_hash = hashlib.sha256(lines[0] + lines[1] + lines[101]).hexdigest()
    summary = root / 'summary.json'
    summary.write_text(json.dumps({'unique_both_sides_local_rows': 2, 'inputs': {'local_csv_sha256': sample_hash}}))
    manifest = root / 'manifest.json'
    manifest.write_text(json.dumps({'captures': [{'capture': str(capture), 'capture_sha256': sha256(capture),
                                                   'flow_csv_sha256': sha256(flows)}]}))
    return capture, flows, pairs, summary, manifest


def test_uniqueness_is_checked_against_unsampled_rows(tmp_path):
    capture, flows, pairs, summary, manifest = inputs(tmp_path)
    out = tmp_path / 'output'
    result = prepare(capture, flows, pairs, summary, manifest, out)
    assert result['sample_rows'] == 2
    assert result['sample_tcp_rows_excluded_reused_tuple'] == 1
    assert result['sample_tcp_rows_with_unique_tuple_in_full_csv'] == 1
    with (out / 'UNVERIFIED_sample_ledger.csv').open() as f:
        rows = list(csv.DictReader(f))
    assert rows[0]['original_flow_csv_row'] == '102'
    assert rows[0]['review_status'] == 'UNVERIFIED'
    assert rows[0]['split'] == ''


def test_refuses_changed_manifest_or_sample_provenance(tmp_path):
    capture, flows, pairs, summary, manifest = inputs(tmp_path)
    capture.write_bytes(b'different')
    with pytest.raises(ValueError, match='hash does not match'):
        prepare(capture, flows, pairs, summary, manifest, tmp_path / 'output')
