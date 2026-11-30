"""Create a provenance-linked, explicitly unverified TII label-review ledger.

This is NOT a training manifest. Feature-similarity candidates are not labels;
ambiguous and unmatched local flows are omitted. No assignment to study splits
is made until source association and session boundaries are independently reviewed.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd

CLASSES = ('Benign', 'DoS', 'DDoS', 'Reconnaissance', 'Brute Force', 'Exploit', 'Web Attack', 'MITM', 'Exfiltration')
# The proposed mapping is deliberately exact and confined to documented source
# label combinations observed in this audit. It still requires expert review.
MAPPING = {
    ('Benign', 'Background', 'Background'): 'Benign',
    ('Benign', 'Text', 'Text'): 'Benign',
    **{('Malicious', 'Bruteforce', f'Bruteforce {p}'): 'Brute Force' for p in ('DNS', 'FTP', 'SSH', 'Telnet')},
    ('Malicious', 'DoS', 'DoS HTTP'): 'DoS',
    ('Malicious', 'DoS', 'DoS MAC'): 'DoS',
    ('Malicious', 'Mirai', 'Mirai DDoS ACK'): 'DDoS',
    ('Malicious', 'Mirai', 'Mirai DDoS SYN'): 'DDoS',
}


def digest(path):
    sha = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for chunk in iter(lambda: handle.read(1048576), b''):
            sha.update(chunk)
    return sha.hexdigest()


def build(audit_dir, output, published_zip):
    audit_dir, output = Path(audit_dir), Path(output)
    if output.exists():
        raise FileExistsError('Output must be a new directory; existing review evidence is never overwritten')
    manifest_path = audit_dir / 'input_manifest.json'
    meta = json.loads((audit_dir / 'summary_metadata.json').read_text())
    manifest = json.loads(manifest_path.read_text())
    summary_path = audit_dir / 'author_match_summary.json'
    summary = json.loads(summary_path.read_text())
    if digest(published_zip) != summary['inputs']['published_zip_sha256']:
        raise ValueError('Published source archive hash differs from the original audit')
    pair_path = audit_dir / 'candidate_pairs_for_review.csv'
    if digest(pair_path) != meta['candidate_pairs_sha256'] or digest(summary_path) != meta['audit_summary_sha256']:
        raise ValueError('Audit evidence changed since the capture summary was produced')
    if manifest['combined_csv_sha256'] != meta['batch_csv_sha256'] or summary['inputs']['local_csv_sha256'] != meta['batch_csv_sha256']:
        raise ValueError('Batch hashes do not match')
    captures = manifest['captures']
    if not captures or len({c['capture_id'] for c in captures}) != len(captures):
        raise ValueError('Missing or duplicated capture IDs')
    if len({c['pcap_sha256'] for c in captures}) != len(captures):
        raise ValueError('Duplicate capture hashes')
    ends, total = [], 0
    for c in captures:
        if c['flow_rows'] <= 0:
            raise ValueError('Capture flow count must be positive')
        if digest(c['pcap_path']) != c['pcap_sha256'] or digest(c['local_csv_path']) != c['local_csv_sha256']:
            raise ValueError(f'Capture or extracted feature file changed: {c["capture_id"]}')
        total += c['flow_rows']
        ends.append(total)
    if total != summary['local_rows']:
        raise ValueError('Capture row counts do not match audit')
    pairs = pd.read_csv(pair_path, dtype={'unique_both_sides': 'boolean'}, keep_default_na=False)
    required = {'local_row', 'published_row', 'Label', 'Traffic Type', 'Traffic Subtype', 'unique_both_sides'}
    if not required.issubset(pairs.columns) or len(pairs) != summary['candidate_pairs']:
        raise ValueError('Candidate pair schema or count differs from audit')
    if pairs['unique_both_sides'].isna().any():
        raise ValueError('Missing uniqueness status')
    for col, upper in [('local_row', total + 1), ('published_row', summary['published_rows_scanned'] + 1)]:
        pairs[col] = pd.to_numeric(pairs[col], errors='raise')
        if not pairs[col].between(2, upper).all() or not (pairs[col] == pairs[col].astype('int64')).all():
            raise ValueError(f'{col} is outside the input or is not an integer row number')
    unique = pairs[pairs['unique_both_sides']].copy()
    # Verify BOTH sides occur exactly once in the complete pair set, not only
    # within the subset declared unique.
    if (pairs['local_row'].value_counts().reindex(unique['local_row']).ne(1).any() or
            pairs['published_row'].value_counts().reindex(unique['published_row']).ne(1).any()):
        raise ValueError('A declared unique candidate occurs more than once')
    matched_local = set(pairs['local_row'])
    ambiguous = matched_local - set(unique['local_row'])
    if len(unique) != summary['unique_both_sides_local_rows'] or len(ambiguous) != summary['ambiguous_local_rows'] or total - len(matched_local) != summary['unmatched_local_rows']:
        raise ValueError('Matching status counts disagree with audit')

    rows, groups, proposed_counts = [], defaultdict(set), Counter()
    for item in unique.itertuples(index=False, name=None):
        d = dict(zip(unique.columns, item))
        index = int(d['local_row']) - 2
        capture_index = bisect.bisect_right(ends, index)
        c = captures[capture_index]
        prior = ends[capture_index - 1] if capture_index else 0
        key = (d['Label'], d['Traffic Type'], d['Traffic Subtype'])
        label = MAPPING.get(key, '')
        if label:
            groups[label].add(c['capture_id'])
            proposed_counts[label] += 1
        rows.append({'capture_id': c['capture_id'], 'capture_sha256': c['pcap_sha256'],
                     'flow_csv_sha256': c['local_csv_sha256'], 'flow_csv_row': index - prior + 2,
                     'published_csv_row': int(d['published_row']), 'source_label': key[0],
                     'source_traffic_type': key[1], 'source_traffic_subtype': key[2],
                     'proposed_class': label, 'review_status': 'UNVERIFIED',
                     'session_id': '', 'split': ''})
    ledger = pd.DataFrame(rows).sort_values(['capture_id', 'flow_csv_row'], kind='stable')
    # Capture counts are only an upper bound: captures can share sessions. No
    # exact split assignment is made on unverified labels and unknown sessions.
    readiness = []
    for name in CLASSES:
        count = len(groups[name])
        readiness.append({'class': name, 'candidate_flows': proposed_counts[name], 'capture_count_upper_bound': count,
                          'candidate_capture_ids': sorted(groups[name]),
                          'has_at_least_three_captures': count >= 3,
                          'verified_independent_sessions': 'unknown'})
    result = {'status': 'NOT_TRAINING_READY', 'total_local_flows': total,
              'unique_candidates_unverified': len(ledger), 'ambiguous_local_flows_excluded': len(ambiguous),
              'unmatched_local_flows_excluded': total - len(matched_local),
              'unmapped_unique_candidates': int(ledger['proposed_class'].eq('').sum()),
              'source_published_zip_sha256': summary['inputs']['published_zip_sha256'],
              'input_manifest_sha256': digest(manifest_path), 'candidate_pairs_sha256': digest(pair_path),
              'classes': readiness,
              'blockers': ['All candidate associations and proposed classes require independent verification.',
                           'Capture-to-session relationships are unknown; capture count is only an upper bound.',
                           'The extractor has not been validated across all required captures and platforms.',
                           'This audit covers only a subset of one approved dataset; external data are excluded.',
                           'At least three independent internal groups per class are necessary, not sufficient, for train/validation/test coverage.']}
    output.mkdir(parents=True)
    ledger_path = output / 'UNVERIFIED_candidate_review_ledger.csv'
    ledger.to_csv(ledger_path, index=False)
    result['ledger_sha256'] = digest(ledger_path)
    (output / 'readiness.json').write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-dir', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--published-zip', required=True)
    args = parser.parse_args()
    result = build(args.audit_dir, args.output, args.published_zip)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
