"""Prepare a class-balanced, exact-vector-disjoint TRUST Lab experiment.

This is an intra-dataset experiment, not an independent evaluation of the
existing application model. Data preparation is streaming and deterministic.
"""
from __future__ import annotations

import argparse
import csv
from contextlib import contextmanager
from zipfile import ZipFile
import gzip
import hashlib
import io
import json
import platform
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
MODEL_MANIFEST = ROOT.parent / 'research/historical_16_class_manifest.json'

# The model bundle uses long feature names while the author's distributed CSVs
# use CICFlowMeter abbreviations. These name correspondences do not prove
# semantic equality to the extractor used to train the deployed model.
MODEL_TO_SOURCE = {
    'ACK Flag Count': 'ACK Flag Cnt',
    'Average Packet Size': 'Pkt Size Avg',
    'Bwd Bulk Rate Avg': 'Bwd Blk Rate Avg',
    'Bwd Bytes/Bulk Avg': 'Bwd Byts/b Avg',
    'Bwd Header Length': 'Bwd Header Len',
    'Bwd IAT Total': 'Bwd IAT Tot',
    'Bwd Init Win Bytes': 'Init Bwd Win Byts',
    'Bwd Packet Length Max': 'Bwd Pkt Len Max',
    'Bwd Packet Length Mean': 'Bwd Pkt Len Mean',
    'Bwd Packet Length Min': 'Bwd Pkt Len Min',
    'Bwd Packet Length Std': 'Bwd Pkt Len Std',
    'Bwd Packet/Bulk Avg': 'Bwd Pkts/b Avg',
    'Bwd Segment Size Avg': 'Bwd Seg Size Avg',
    'CWR Flag Count': 'CWE Flag Count',
    'ECE Flag Count': 'ECE Flag Cnt',
    'FIN Flag Count': 'FIN Flag Cnt',
    'FWD Init Win Bytes': 'Init Fwd Win Byts',
    'Flow Bytes/s': 'Flow Byts/s',
    'Flow Packets/s': 'Flow Pkts/s',
    'Fwd Bulk Rate Avg': 'Fwd Blk Rate Avg',
    'Fwd Bytes/Bulk Avg': 'Fwd Byts/b Avg',
    'Fwd Header Length': 'Fwd Header Len',
    'Fwd IAT Total': 'Fwd IAT Tot',
    'Fwd Packet Length Max': 'Fwd Pkt Len Max',
    'Fwd Packet Length Mean': 'Fwd Pkt Len Mean',
    'Fwd Packet Length Min': 'Fwd Pkt Len Min',
    'Fwd Packet Length Std': 'Fwd Pkt Len Std',
    'Fwd Packet/Bulk Avg': 'Fwd Pkts/b Avg',
    'Fwd Segment Size Avg': 'Fwd Seg Size Avg',
    'PSH Flag Count': 'PSH Flag Cnt',
    'Packet Length Max': 'Pkt Len Max',
    'Packet Length Mean': 'Pkt Len Mean',
    'Packet Length Min': 'Pkt Len Min',
    'Packet Length Std': 'Pkt Len Std',
    'Packet Length Variance': 'Pkt Len Var',
    'RST Flag Count': 'RST Flag Cnt',
    'SYN Flag Count': 'SYN Flag Cnt',
    'Subflow Bwd Bytes': 'Subflow Bwd Byts',
    'Subflow Bwd Packets': 'Subflow Bwd Pkts',
    'Subflow Fwd Bytes': 'Subflow Fwd Byts',
    'Subflow Fwd Packets': 'Subflow Fwd Pkts',
    'Total Bwd packets': 'Tot Bwd Pkts',
    'Total Fwd Packet': 'Tot Fwd Pkts',
    'Total Length of Bwd Packet': 'TotLen Bwd Pkts',
    'Total Length of Fwd Packet': 'TotLen Fwd Pkts',
    'URG Flag Count': 'URG Flag Cnt',
}


class ConcatenatedParts(io.RawIOBase):
    """Sequentially read the source's byte-split gzip file without assembling it."""
    def __init__(self, paths):
        self.paths = iter(paths)
        self.current = None

    def readable(self):
        return True

    def readinto(self, b):
        view = memoryview(b)
        total = 0
        while total < len(view):
            if self.current is None:
                try:
                    self.current = open(next(self.paths), 'rb')
                except StopIteration:
                    break
            n = self.current.readinto(view[total:])
            if not n:
                self.current.close()
                self.current = None
            else:
                total += n
        return total

    def close(self):
        if self.current is not None:
            self.current.close()
        super().close()


def source_parts(root: Path, label: str):
    directory = root / 'Datasets' / label
    recovered = directory / 'PortScan_recovered.csv.zip'
    if label == 'PortScan' and recovered.is_file():
        return [recovered]
    single = directory / f'{label}.csv.gz'
    parts = sorted(directory.glob(f'{label}.csv.gz.[0-9][0-9][0-9]'))
    if single.is_file() and parts:
        raise ValueError(f'Both gzip and parts found in {directory}; remove ambiguity')
    if single.is_file():
        return [single]
    if not parts or [p.suffix for p in parts] != [f'.{i:03d}' for i in range(1, len(parts)+1)]:
        raise ValueError(f'Missing or noncontiguous gzip parts: {directory}')
    return parts


@contextmanager
def open_source(parts):
    if len(parts) == 1 and parts[0].suffix == '.zip':
        with ZipFile(parts[0]) as archive:
            members = [n for n in archive.namelist() if n.endswith('.csv') and not n.startswith('__MACOSX/')]
            if len(members) != 1:
                raise ValueError(f'Expected exactly one CSV in {parts[0]}')
            with archive.open(members[0]) as stream:
                yield stream
    else:
        with ConcatenatedParts(parts) as raw:
            with io.BufferedReader(raw) as stream:
                with gzip.GzipFile(fileobj=stream, mode='rb') as uncompressed:
                    yield uncompressed


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def sample_one(label, parts, features, limit, seed, chunk_size):
    # The paper identifies CWE as a naming error in four class archives.
    with open_source(parts) as probe:
        header = next(csv.reader([probe.readline().decode('utf-8-sig')]))
    mapping = {f: MODEL_TO_SOURCE.get(f, f) for f in features}
    if 'CWR Flag Cnt' in header:
        mapping['CWR Flag Count'] = 'CWR Flag Cnt'
    missing = [source for source in mapping.values() if source not in header]
    if missing:
        raise ValueError(f'{label}: required source columns missing: {missing}')
    if len(set(mapping.values())) != len(mapping):
        raise ValueError('Feature mapping is not one-to-one')
    source_features = list(mapping.values())
    coalesce_flags = 'CWR Flag Cnt' in header and 'CWE Flag Count' in header
    if coalesce_flags:
        source_features.append('CWE Flag Count')
    derived_seed = int.from_bytes(hashlib.sha256(f'{seed}:{label}'.encode()).digest()[:8], 'big')
    rng = np.random.default_rng(derived_seed)
    sampled = None
    seen = 0
    raw_labels = {}
    truncated = False
    # Published spellings: reject unexpected class labels instead of relabeling.
    raw_exceptions = {'C2Beaconing': 'C2Beac', 'Exfiltration': 'Exfiltracion',
                      'Exploitation': 'Explotacion'}
    expected = raw_exceptions.get(label, label).casefold()
    with open_source(parts) as uncompressed:
        try:
            for chunk in pd.read_csv(uncompressed, usecols=source_features+['Label'], chunksize=chunk_size, low_memory=False):
                seen += len(chunk)
                for value, count in chunk.Label.fillna('<missing>').astype(str).value_counts().items():
                    raw_labels[value] = raw_labels.get(value, 0) + int(count)
                invalid_labels = [v for v in chunk.Label.fillna('<missing>').astype(str).unique() if v.strip().casefold() != expected]
                if invalid_labels:
                    raise ValueError(f'{label}: unexpected source labels {invalid_labels}')
                chunk['_priority'] = rng.random(len(chunk))
                if len(chunk) > limit:
                    chunk = chunk.nsmallest(limit, '_priority')
                sampled = chunk if sampled is None else pd.concat([sampled, chunk], ignore_index=True).nsmallest(limit, '_priority')
        except EOFError:
            if label != 'PortScan' or parts[0].suffix == '.zip':
                raise
            truncated = True
    if sampled is None or sampled.empty:
        raise ValueError(f'No rows: {label}')
    flag_fallbacks = 0
    if coalesce_flags:
        correct = pd.to_numeric(sampled['CWR Flag Cnt'], errors='coerce')
        legacy = pd.to_numeric(sampled['CWE Flag Count'], errors='coerce')
        if ((correct.notna()) & (legacy.notna()) & (correct != legacy)).any():
            raise ValueError(f'{label}: conflicting CWR/CWE flag values')
        flag_fallbacks = int((correct.isna() & legacy.notna()).sum())
        sampled['CWR Flag Cnt'] = correct.fillna(legacy)
        sampled = sampled.drop(columns=['CWE Flag Count'])
    sampled = sampled.drop(columns=['_priority','Label']).rename(columns={v:k for k,v in mapping.items()})
    sampled = sampled[features].apply(pd.to_numeric, errors='coerce')
    invalid = int((~np.isfinite(sampled.to_numpy(dtype=np.float64))).sum())
    sampled = sampled.replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(np.float64)
    sampled['Label'] = label
    return sampled, {'available_rows': seen, 'sampled_rows': len(sampled), 'raw_source_labels': raw_labels,
                     'feature_mapping': mapping, 'coalesced_cwe_when_cwr_missing': flag_fallbacks, 'truncated_source': truncated,
                     'sampled_nonfinite_values_filled_zero': invalid,
                     'files': [{'name': p.name, 'bytes': p.stat().st_size, 'sha256': sha256(p)} for p in parts]}


def prepare(root, out, limit=1500, seed=42, chunk_size=30000):
    spec = json.loads(MODEL_MANIFEST.read_text())
    classes = spec['classes']
    features = spec['feature_order']
    if len(classes) != 16 or len(features) != 74:
        raise ValueError('Unexpected deployed model schema')
    sources = {label: source_parts(root, label) for label in classes}
    out.mkdir(parents=True, exist_ok=False)
    samples = []
    info = {}
    for label in classes:
        print(f'Sampling {label}...', flush=True)
        frame, info[label] = sample_one(label, sources[label], features, limit, seed, chunk_size)
        samples.append(frame)
    data = pd.concat(samples, ignore_index=True)
    # Canonicalize -0.0, byte order, and non-finite values before hashing.
    values = data[features].to_numpy(dtype='<f8', copy=True)
    values[values == 0] = 0.0
    fingerprints = [hashlib.blake2b(row.tobytes(), digest_size=16).hexdigest() for row in values]
    # Split assignment is a hash of fingerprint + seed, never label; therefore
    # identical vectors, including contradictory labels, stay together.
    def partition(fp):
        val = int.from_bytes(hashlib.blake2b(f'{seed}:{fp}'.encode(), digest_size=8).digest(), 'big') / 2**64
        return 'train' if val < .60 else 'validation' if val < .80 else 'test'
    parts = np.array([partition(fp) for fp in fingerprints])
    hashes = pd.Series(fingerprints)
    counts = {name: {} for name in ('train', 'validation', 'test')}
    for name in counts:
        subset = data.loc[parts == name].reset_index(drop=True)
        counts[name] = {label: int((subset.Label == label).sum()) for label in classes}
        subset.to_pickle(out / f'{name}.pkl')
    labels_per_hash = pd.DataFrame({'hash': hashes, 'label': data.Label}).groupby('hash').label.nunique()
    all_hash_sets = [set(hashes[parts == p]) for p in counts]
    overlap = sum(len(all_hash_sets[i] & all_hash_sets[j]) for i in range(3) for j in range(i+1,3))
    if overlap:
        raise AssertionError('Identical vectors crossed partitions')
    if any(counts['train'][c] == 0 for c in classes):
        raise ValueError('At least one class missing from training set')
    warnings = [f'{split}: {c} has only {n} sampled examples' for split, cs in counts.items() for c,n in cs.items() if n < 10]
    manifest = {
        'dataset': 'TRUST Lab author repository', 'source_url': 'https://github.com/trustlabupct/trustlab_dataset',
        'dataset_doi': '10.82432/10317/21203', 'source_root': str(root.resolve()),
        'random_seed': seed, 'max_sampled_rows_per_class': limit, 'classes': classes, 'features': features, 'preparation_script_sha256': sha256(Path(__file__)),
        'model_to_source_feature_mapping_note': 'Each class records its actual mapping, including source-specific CWR/CWE spellings.',
        'sampling': 'Uniform priority reservoir sampled independently within each source class; class-balanced selection changes prevalence.',
        'split': 'BLAKE2b-128 fingerprint of zero-filled canonical 74-feature float64 vector, seed-hashed into 60/20/20 partitions; identical vectors, even across classes, share a split.',
        'input_cleaning': 'Non-numeric and non-finite sampled feature values replaced with zero before fingerprinting and training.',
        'per_class_sources': info, 'partition_class_counts': counts,
        'partition_file_sha256': {p: sha256(out / f'{p}.pkl') for p in counts},
        'unique_feature_vectors': int(hashes.nunique()), 'conflicting_label_feature_vectors': int((labels_per_hash > 1).sum()),
        'cross_partition_exact_vector_overlap': overlap, 'support_warnings': warnings,
        'versions': {'python': platform.python_version(), 'numpy': np.__version__, 'pandas': pd.__version__},
        'limitations': [
            'The source combines sessions into class CSVs; this is an exact-vector-disjoint split, not an independent capture, campaign, time, or environment split.',
            'Rows may be near-duplicates or from the same session across partitions; metrics do not establish external validity.',
            'Class-balanced sampling changes observed prevalence and any false-positive workload interpretation.',
            'The existing deployed model was trained on TRUST Lab; unknown training membership makes this test unsuitable for evaluating that pre-existing model.',
            'Feature mapping including CWE/CWR is inferred by name, not experimentally validated against the deployed training extractor.',
            'Destination port is one of the deployed 74 inputs and may act as a scenario identifier. This experiment does not reproduce the supplied thesis which reports excluding ports and using 66 features.',
            'The original PortScan gzip is truncated; the authors provide a recovered CSV archive. It contains recovered rows only and may not represent the full capture.',
            'Directory class names provide targets. Source label spelling/value distribution is recorded for audit.',
        ],
    }
    (out/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    print(json.dumps({'rows':len(data), 'counts': counts, 'warnings': warnings, 'output':str(out)}, indent=2), flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True, help='Root containing Datasets/<class>')
    parser.add_argument('--output', type=Path, required=True, help='New output directory; must not exist')
    parser.add_argument('--sample-per-class', type=int, default=1500)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--chunk-size', type=int, default=30000)
    args=parser.parse_args()
    if args.sample_per_class < 1 or args.chunk_size < 1:
        parser.error('sample-per-class and chunk-size must be positive')
    prepare(args.source, args.output, args.sample_per_class, args.seed, args.chunk_size)

if __name__ == '__main__':
    main()
