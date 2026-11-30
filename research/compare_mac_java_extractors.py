"""Compare unique-direction flow features; diagnostic, not extractor validation."""
import argparse
import hashlib
import json
from pathlib import Path
import numpy as np
import pandas as pd

KEY = ['Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol']
EXCLUDE = {'Flow ID', 'Timestamp', 'Label', *KEY}


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def compare(mac_path, java_path):
    mac = pd.read_csv(mac_path)
    java = pd.read_csv(java_path)
    for name, frame in [('mac', mac), ('java', java)]:
        if not set(KEY).issubset(frame.columns) or frame[KEY].isna().any().any():
            raise ValueError(f'{name}: missing tuple fields')
        if frame.duplicated(KEY).any():
            raise ValueError(f'{name}: repeated tuples require time-aware flow matching')
    merged = mac.merge(java, on=KEY, how='inner', suffixes=('_mac', '_java'), validate='one_to_one')
    common = [c for c in mac.columns if c in java.columns and c not in EXCLUDE]
    if merged.empty or not common:
        raise ValueError('No matched flows or shared numerical features')
    differences = {}
    for feature in common:
        x = pd.to_numeric(merged[feature + '_mac'], errors='raise').to_numpy(dtype=float)
        y = pd.to_numeric(merged[feature + '_java'], errors='raise').to_numpy(dtype=float)
        close = np.isclose(x, y, rtol=1e-6, atol=1e-9, equal_nan=True)
        if not close.all():
            differences[feature] = int((~close).sum())
    return {'mac_sha256': digest(mac_path), 'java_sha256': digest(java_path),
            'mac_flows': len(mac), 'java_flows': len(java), 'matched_directed_tuples': len(merged),
            'shared_features_compared': len(common), 'features_with_differences': len(differences),
            'different_flow_count_by_feature': differences,
            'tolerances': {'relative': 1e-6, 'absolute': 1e-9},
            'limitation': 'Unique directed five-tuples on one synthetic capture only; timestamps excluded. Does not validate either extractor or represent general field or traffic coverage.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mac', type=Path)
    parser.add_argument('java', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    text = json.dumps(compare(args.mac, args.java), indent=2, allow_nan=False) + '\n'
    if args.output:
        args.output.write_text(text)
    print(text, end='')


if __name__ == '__main__':
    main()
