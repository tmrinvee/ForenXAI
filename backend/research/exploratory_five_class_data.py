"""Build unverified TII candidates for an exploratory, flow-level diagnostic.

These data are NOT a validated dataset, capture-independent split, or deployment
artifact. Prototype flow features are known to have extraction defects. The
publisher matches omit timestamps, and candidate labels are not verified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
BASE = ROOT / 'datasets/TII-SSRC-23/derived/cicflowmeter_prototype'
MANIFEST = BASE / 'manifest.json'
LEDGER = ROOT / 'research/tii_label_review_ledger/UNVERIFIED_candidate_review_ledger.csv'
RECON_PAIRS = ROOT / 'research/tii_information_sample_audit/candidate_pairs_for_review.csv'
RECON_SUMMARY = ROOT / 'research/tii_information_sample_audit/summary.json'
AUDIO_PAIRS = ROOT / 'research/tii_audio_candidate_audit/candidate_pairs_for_review.csv'
AUDIO_SUMMARY = ROOT / 'research/tii_audio_candidate_audit/summary.json'
NO_FEATURE = {'Flow ID', 'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Timestamp', 'Protocol', 'Label'}
MAPPING = {
 ('Benign', 'Background', 'Background'): 'Benign',
 ('Benign', 'Text', 'Text'): 'Benign',
 ('Benign', 'Audio', 'Audio'): 'Benign',
 ('Malicious', 'DoS', 'DoS HTTP'): 'DoS',
 ('Malicious', 'Mirai', 'Mirai DDoS ACK'): 'DDoS',
 ('Malicious', 'Mirai', 'Mirai DDoS SYN'): 'DDoS',
 ('Malicious', 'Bruteforce', 'Bruteforce DNS'): 'Brute Force',
 ('Malicious', 'Bruteforce', 'Bruteforce FTP'): 'Brute Force',
 ('Malicious', 'Bruteforce', 'Bruteforce SSH'): 'Brute Force',
 ('Malicious', 'Bruteforce', 'Bruteforce Telnet'): 'Brute Force',
 ('Malicious', 'Information Gathering', 'Information Gathering'): 'Reconnaissance',
}


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def select_rows(flows, row_numbers, labels, capture):
    """CSV row number is 1-based, and row 1 is the header."""
    rows = pd.to_numeric(pd.Series(row_numbers), errors='raise')
    if rows.isna().any() or (rows % 1 != 0).any() or rows.duplicated().any():
        raise ValueError(f'{capture}: invalid or duplicated flow row numbers')
    rows = rows.astype('int64')
    if ((rows < 2) | (rows > len(flows) + 1)).any():
        raise ValueError(f'{capture}: flow row out of range')
    if len(rows) != len(labels):
        raise ValueError(f'{capture}: row/label mismatch')
    selected = flows.iloc[rows.to_numpy() - 2].copy().reset_index(drop=True)
    selected.insert(0, 'FlowCSVRow', rows.to_numpy())
    selected.insert(0, 'CaptureID', capture)
    selected['Label'] = np.asarray(labels)
    return selected


def map_labels(frame, columns):
    values = [MAPPING.get(tuple(x)) for x in frame[list(columns)].itertuples(index=False, name=None)]
    if any(v is None for v in values):
        raise ValueError('Unrecognized source label tuple; no implicit class mapping allowed')
    return values


def compare_sample_hash(path, expected):
    h = hashlib.sha256()
    with path.open('rb') as f:
        h.update(f.readline())
        for idx, line in enumerate(f):
            if idx % 100 == 0:
                h.update(line)
    if h.hexdigest() != expected:
        raise ValueError('Reconstructed reconnaissance sample hash differs from prior matching audit')


def assemble(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    data_path, meta_path = output / 'candidate_flows.csv', output / 'candidate_metadata.json'
    if data_path.exists() or meta_path.exists():
        raise FileExistsError('Choose a new output directory; existing candidate files are not overwritten')
    entries = {Path(e['capture']).stem: e for e in json.loads(MANIFEST.read_text())['captures']}
    ledger = pd.read_csv(LEDGER)
    if set(ledger['review_status']) != {'UNVERIFIED'}:
        raise ValueError('Unexpected ledger review status')
    ledger = ledger[ledger.capture_id != 'mac_dos'].copy()
    mapped = map_labels(ledger, ['source_label', 'source_traffic_type', 'source_traffic_subtype'])
    if not np.array_equal(np.asarray(mapped), ledger.proposed_class.to_numpy()):
        raise ValueError('Proposed class differs from explicit source mapping')
    parts = []
    input_hashes = {str(p.relative_to(ROOT)): digest(p) for p in [MANIFEST, LEDGER, RECON_PAIRS, RECON_SUMMARY, AUDIO_PAIRS, AUDIO_SUMMARY]}
    features = None
    excluded_protocol = {}
    capture_ids = list(sorted(ledger.capture_id.unique())) + ['audio', 'information_gathering']
    for capture in capture_ids:
        entry = entries[capture]
        path, pcap = ROOT / entry['flow_csv'], ROOT / entry['capture']
        actual_flow_hash, actual_capture_hash = digest(path), digest(pcap)
        if actual_flow_hash != entry['flow_csv_sha256'] or actual_capture_hash != entry['capture_sha256']:
            raise ValueError(f'{capture}: file differs from source extraction manifest')
        input_hashes[str(path.relative_to(ROOT))] = actual_flow_hash
        input_hashes[str(pcap.relative_to(ROOT))] = actual_capture_hash
        if capture == 'information_gathering':
            summary = json.loads(RECON_SUMMARY.read_text())
            compare_sample_hash(path, summary['inputs']['local_csv_sha256'])
            pairs = pd.read_csv(RECON_PAIRS)
            pairs = pairs[pairs.unique_both_sides == True].copy()  # noqa: E712
            if len(pairs) != summary['unique_both_sides_local_rows']:
                raise ValueError('Reconnaissance candidate count mismatch')
            pairs['original_flow_row'] = (pairs.local_row - 2) * 100 + 2
            # Reading only every hundredth row is equivalent to original sample.
            flows = pd.read_csv(path, skiprows=lambda i: i > 0 and (i - 1) % 100 != 0)
            selected = select_rows(flows, pairs.local_row, map_labels(pairs, ['Label', 'Traffic Type', 'Traffic Subtype']), capture)
            selected['FlowCSVRow'] = pairs.original_flow_row.to_numpy()
        elif capture == 'audio':
            summary = json.loads(AUDIO_SUMMARY.read_text())
            if actual_flow_hash != summary['inputs']['local_csv_sha256']:
                raise ValueError('Audio flow CSV differs from source audit')
            pairs = pd.read_csv(AUDIO_PAIRS)
            pairs = pairs[pairs.unique_both_sides == True].copy()  # noqa: E712
            if len(pairs) != summary['unique_both_sides_local_rows']:
                raise ValueError('Audio candidate count mismatch')
            selected = select_rows(pd.read_csv(path), pairs.local_row, map_labels(pairs, ['Label', 'Traffic Type', 'Traffic Subtype']), capture)
        else:
            group = ledger[ledger.capture_id == capture]
            if set(group.flow_csv_sha256) != {actual_flow_hash} or set(group.capture_sha256) != {actual_capture_hash}:
                raise ValueError(f'{capture}: ledger hashes do not match source')
            selected = select_rows(pd.read_csv(path), group.flow_csv_row, group.proposed_class, capture)
        protocol = pd.to_numeric(selected['Protocol'], errors='raise')
        excluded_protocol[capture] = int((~protocol.isin([6, 17])).sum())
        selected = selected.loc[protocol.isin([6, 17])].copy()
        current = [x for x in selected.columns if x not in NO_FEATURE | {'CaptureID', 'FlowCSVRow'}]
        if features is None:
            features = current
        if current != features:
            raise ValueError(f'{capture}: inconsistent numeric feature schema')
        for col in features:
            selected[col] = pd.to_numeric(selected[col], errors='raise')
        parts.append(selected[['CaptureID', 'FlowCSVRow', 'Label', *features]])
        print(f'{capture}: {len(selected)} candidate rows, excluded protocol={excluded_protocol[capture]}', flush=True)
    data = pd.concat(parts, ignore_index=True)
    if data.duplicated(['CaptureID', 'FlowCSVRow']).any():
        raise ValueError('Duplicate source flow rows')
    data[features] = data[features].replace([np.inf, -np.inf], np.nan)
    before = len(data)
    # Conflicting labels for identical complete numeric feature vectors are removed;
    # same-label duplicates are retained only once BEFORE the random split.
    # This avoids identical-vector contamination but changes sample prevalence.
    vector_hash = pd.util.hash_pandas_object(data[features], index=False)
    duplicate_mask = vector_hash.duplicated(keep=False)
    duplicate_rows = data.loc[duplicate_mask]
    duplicate_hashes = vector_hash[duplicate_mask]
    if duplicate_rows.drop_duplicates(features).shape[0] != duplicate_hashes.nunique():
        raise ValueError('Feature hash collision in duplicate groups; refusing to deduplicate')
    conflicts = data.groupby(vector_hash)['Label'].nunique()
    conflicting = set(conflicts[conflicts > 1].index)
    conflict_mask = vector_hash.isin(conflicting)
    conflict_count = int(conflict_mask.sum())
    data = data.loc[~conflict_mask].drop_duplicates(features, keep='first').copy()
    data.to_csv(data_path, index=False)
    metadata = {
      'status': 'UNVERIFIED_EXPLORATORY_ONLY',
      'scope': 'One source dataset, publisher-matched candidate labels, known-defective prototype extraction, flow-random split only. Not validated or suitable for deployment or generalization claims.',
      'classes': CLASSES, 'feature_order': features,
      'excluded_features': sorted(NO_FEATURE),
      'original_candidates': before, 'excluded_conflicting_feature_rows': conflict_count,
      'excluded_same_label_duplicate_rows': before - conflict_count - len(data),
      'deduplication': 'Identical complete feature vectors with conflicting labels excluded; same-label identical vectors retained once before splitting; changes prevalence and class counts.',
      'candidate_counts': {c: int((data.Label == c).sum()) for c in CLASSES},
      'counts_by_capture': data.groupby(['Label', 'CaptureID']).size().to_dict() if False else [
          {'label': c, 'capture': cap, 'rows': int(n)} for (c, cap), n in data.groupby(['Label', 'CaptureID']).size().items()],
      'excluded_non_tcp_udp_by_capture': excluded_protocol,
      'source_hashes_sha256': input_hashes, 'script_sha256': digest(Path(__file__)),
      'output_sha256': digest(data_path),
      'limitations': ['Candidate labels are not independently verified.', 'Known extractor defects; no common extractor validation.', 'Capture/session independence unknown.', 'Reconnaissance sample contains fragmented traffic with no safe packet linkage.', 'Flow-random splits share captures across partitions and are optimistic.', 'Removed duplicate vectors affect measured prevalence.']
    }
    meta_path.write_text(json.dumps(metadata, indent=2) + '\n')
    print(json.dumps({'path': str(data_path), 'candidate_counts': metadata['candidate_counts'], 'conflicting_feature_rows_removed': conflict_count, 'same_label_duplicates_removed': before - conflict_count - len(data), 'rows': len(data)}, indent=2), flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, default=ROOT / 'research/exploratory_five_class')
    args = p.parse_args()
    assemble(args.output)


if __name__ == '__main__':
    main()
