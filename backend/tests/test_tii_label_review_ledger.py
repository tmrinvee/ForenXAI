import json

import pandas as pd
import pytest

from research.tii_label_review_ledger import build, digest


def fixture(tmp_path):
    audit = tmp_path / 'audit'
    audit.mkdir()
    published = tmp_path / 'source.zip'
    published.write_bytes(b'author source')
    captures = []
    for identifier in ('a', 'b'):
        pcap = tmp_path / f'{identifier}.pcap'
        flows = tmp_path / f'{identifier}.csv'
        pcap.write_bytes(f'pcap-{identifier}'.encode())
        flows.write_text('feature\n1\n2\n')
        captures.append({'capture_id': identifier, 'pcap_path': str(pcap), 'pcap_sha256': digest(pcap),
                         'local_csv_path': str(flows), 'local_csv_sha256': digest(flows), 'flow_rows': 2})
    manifest = {'captures': captures, 'combined_csv_sha256': 'ab' * 32}
    (audit / 'input_manifest.json').write_text(json.dumps(manifest))
    summary = {'inputs': {'local_csv_sha256': 'ab' * 32, 'published_zip_sha256': digest(published)},
               'local_rows': 4, 'published_rows_scanned': 4, 'candidate_pairs': 4,
               'unique_both_sides_local_rows': 2, 'ambiguous_local_rows': 1, 'unmatched_local_rows': 1}
    summary_path = audit / 'author_match_summary.json'
    summary_path.write_text(json.dumps(summary))
    pairs_path = audit / 'candidate_pairs_for_review.csv'
    pd.DataFrame([
        (2, 2, 'Benign', 'Background', 'Background', True),
        (3, 3, 'Malicious', 'DoS', 'DoS HTTP', False),
        (3, 4, 'Malicious', 'DoS', 'DoS HTTP', False),
        (5, 5, 'Malicious', 'Mirai', 'Mirai DDoS SYN', True),
    ], columns=['local_row', 'published_row', 'Label', 'Traffic Type', 'Traffic Subtype', 'unique_both_sides']).to_csv(pairs_path, index=False)
    (audit / 'summary_metadata.json').write_text(json.dumps({'candidate_pairs_sha256': digest(pairs_path),
        'audit_summary_sha256': digest(summary_path), 'batch_csv_sha256': 'ab' * 32}))
    return audit, published


def test_candidate_ledger_excludes_nonunique_and_never_marks_verified(tmp_path):
    audit, published = fixture(tmp_path)
    result = build(audit, tmp_path / 'result', published)
    ledger = pd.read_csv(tmp_path / 'result' / 'UNVERIFIED_candidate_review_ledger.csv')
    assert result['status'] == 'NOT_TRAINING_READY'
    assert result['unique_candidates_unverified'] == 2
    assert result['ambiguous_local_flows_excluded'] == 1
    assert result['unmatched_local_flows_excluded'] == 1
    assert ledger['capture_id'].tolist() == ['a', 'b']
    assert ledger['flow_csv_row'].tolist() == [2, 3]
    assert ledger['published_csv_row'].tolist() == [2, 5]
    assert ledger['proposed_class'].tolist() == ['Benign', 'DDoS']
    assert (ledger['review_status'] == 'UNVERIFIED').all()
    assert ledger['split'].isna().all() and ledger['session_id'].isna().all()
    assert all(x['capture_count_upper_bound'] < 3 for x in result['classes'])
    assert digest(tmp_path / 'result' / 'UNVERIFIED_candidate_review_ledger.csv') == result['ledger_sha256']


def test_changed_source_and_input_rejected(tmp_path):
    audit, published = fixture(tmp_path)
    published.write_bytes(b'tampered')
    with pytest.raises(ValueError, match='archive hash'):
        build(audit, tmp_path / 'result', published)
    published.write_bytes(b'author source')
    (tmp_path / 'a.pcap').write_bytes(b'tampered')
    with pytest.raises(ValueError, match='Capture or extracted'):
        build(audit, tmp_path / 'result', published)


def test_duplicate_claimed_unique_rejected(tmp_path):
    audit, published = fixture(tmp_path)
    pairs_path = audit / 'candidate_pairs_for_review.csv'
    pairs = pd.read_csv(pairs_path)
    pairs.loc[1, 'local_row'] = 2
    pairs.to_csv(pairs_path, index=False)
    meta_path = audit / 'summary_metadata.json'
    meta = json.loads(meta_path.read_text())
    meta['candidate_pairs_sha256'] = digest(pairs_path)
    meta_path.write_text(json.dumps(meta))
    with pytest.raises(ValueError, match='declared unique'):
        build(audit, tmp_path / 'result', published)
