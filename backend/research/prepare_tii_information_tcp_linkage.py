"""Prepare sample rows unique by tuple in the *full* reconnaissance flow CSV.

Outputs are provenance-bound diagnostic inputs, not training data.  The sample
is systematic and source labels remain unverified.  Use with
``audit_tii_tcp_packet_linkage.py`` for independent packet-field comparisons.
"""
from __future__ import annotations
import argparse, csv, hashlib, json
from collections import Counter
from pathlib import Path
from audit_tii_tcp_packet_linkage import key, sha256


def prepare(capture, full_flows, pairs_file, sample_summary, extraction_manifest, output_dir):
    summary = json.loads(Path(sample_summary).read_text())
    manifest = json.loads(Path(extraction_manifest).read_text())
    entries = [v for v in manifest['captures'] if Path(v['capture']).name == 'information_gathering.pcap']
    if len(entries) != 1:
        raise ValueError('Expected one information capture in extraction manifest')
    cap_hash, full_hash = sha256(capture), sha256(full_flows)
    if cap_hash != entries[0]['capture_sha256'] or full_hash != entries[0]['flow_csv_sha256']:
        raise ValueError('Capture or full CSV hash does not match extraction manifest')
    with open(pairs_file, newline='') as f:
        pairs = {int(r['local_row']): r for r in csv.DictReader(f) if r['unique_both_sides'] == 'True'}
    if len(pairs) != summary['unique_both_sides_local_rows']:
        raise ValueError('Candidate pair count does not match summary')
    sampled = {}
    sample_hash = hashlib.sha256()
    with open(full_flows, 'rb') as f:
        header = f.readline(); sample_hash.update(header)
        for index, line in enumerate(f):
            if index % 100 == 0:
                sample_hash.update(line)
                sample_line = index // 100 + 2
                if sample_line not in pairs:
                    raise ValueError(f'Missing candidate for sample row {sample_line}')
                sampled[index + 2] = (line, pairs[sample_line])
    if sample_hash.hexdigest() != summary['inputs']['local_csv_sha256']:
        raise ValueError('Reconstructed systematic sample hash differs from published-match audit')
    fields = next(csv.reader([header.decode('utf-8').rstrip('\r\n')]))
    def parse(line):
        return dict(zip(fields, next(csv.reader([line.decode('utf-8').rstrip('\r\n')]))))
    sampled_tcp = {}
    for row_number, (line, pair) in sampled.items():
        row = parse(line)
        if row['Protocol'] == '6':
            sampled_tcp[row_number] = (row, pair)
    candidate_keys = {key(r['Src IP'], r['Src Port'], r['Dst IP'], r['Dst Port']) for r, _ in sampled_tcp.values()}
    occurrences = Counter()
    with open(full_flows, newline='') as f:
        for row in csv.DictReader(f):
            if row['Protocol'] != '6':
                continue
            k = key(row['Src IP'], row['Src Port'], row['Dst IP'], row['Dst Port'])
            if k in candidate_keys:
                occurrences[k] += 1
    selected = [(n, row, pair) for n, (row, pair) in sampled_tcp.items()
                if occurrences[key(row['Src IP'], row['Src Port'], row['Dst IP'], row['Dst Port'])] == 1]
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=False)
    flow_subset = output_dir / 'unique_sample_tcp_flows.csv'
    with flow_subset.open('x', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader()
        for _, row, _ in selected: w.writerow(row)
    subset_hash = sha256(flow_subset)
    ledger_path = output_dir / 'UNVERIFIED_sample_ledger.csv'
    columns = ['capture_id', 'capture_sha256', 'flow_csv_sha256', 'flow_csv_row', 'published_csv_row',
               'source_label', 'source_traffic_type', 'source_traffic_subtype', 'original_flow_csv_row',
               'review_status', 'session_id', 'split']
    with ledger_path.open('x', newline='') as f:
        w = csv.DictWriter(f, fieldnames=columns); w.writeheader()
        for subset_row, (original_row, _, p) in enumerate(selected, start=2):
            w.writerow({'capture_id': 'information_gathering', 'capture_sha256': cap_hash,
                'flow_csv_sha256': subset_hash, 'flow_csv_row': subset_row, 'published_csv_row': p['published_row'],
                'source_label': p['Label'], 'source_traffic_type': p['Traffic Type'],
                'source_traffic_subtype': p['Traffic Subtype'], 'original_flow_csv_row': original_row,
                'review_status': 'UNVERIFIED', 'session_id': '', 'split': ''})
    result = {'scope': 'Unique tuple means once in full TCP flow CSV; sample associations and labels remain unverified.',
        'capture_sha256': cap_hash, 'full_flow_csv_sha256': full_hash,
        'candidate_pairs_sha256': sha256(pairs_file), 'candidate_summary_sha256': sha256(sample_summary),
        'extraction_manifest_sha256': sha256(extraction_manifest),
        'systematic_sample_sha256': sample_hash.hexdigest(), 'sample_rows': len(sampled),
        'sample_tcp_rows': len(sampled_tcp), 'sample_tcp_rows_with_unique_tuple_in_full_csv': len(selected),
        'sample_tcp_rows_excluded_reused_tuple': len(sampled_tcp) - len(selected),
        'flow_subset_sha256': subset_hash, 'review_ledger_sha256': sha256(ledger_path)}
    (output_dir / 'preparation.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('capture', 'full-flows', 'pairs', 'summary', 'manifest', 'output-dir'):
        p.add_argument('--' + arg, required=True)
    a = p.parse_args()
    print(json.dumps(prepare(a.capture, a.full_flows, a.pairs, a.summary, a.manifest, a.output_dir), indent=2))

if __name__ == '__main__':
    main()
