"""Combine TII local flow tables into one auditable matching batch.

The input declarations are not proof the specified PCAP produced a CSV; retain
independent extractor logs and verify this relationship before training.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from research.tii_feature_match_audit import sha256


def combine(captures, output):
    output = Path(output)
    if output.exists():
        raise FileExistsError('output must be a new directory')
    if not captures:
        raise ValueError('at least one capture is required')
    ids = [entry[0] for entry in captures]
    if len(set(ids)) != len(ids) or any(not s.strip() or s != s.strip() for s in ids):
        raise ValueError('capture IDs must be unique, nonempty and have no surrounding whitespace')
    entries = []
    for identifier, pcap, table in captures:
        pcap, table = Path(pcap).resolve(strict=True), Path(table).resolve(strict=True)
        entries.append({'capture_id': identifier, 'pcap_path': str(pcap), 'pcap_sha256': sha256(pcap),
                        'local_csv_path': str(table), 'local_csv_sha256': sha256(table)})
    if len({e['pcap_sha256'] for e in entries}) != len(entries):
        raise ValueError('the same PCAP cannot be included more than once')
    if len({e['local_csv_path'] for e in entries}) != len(entries):
        raise ValueError('the same CSV cannot be included more than once')
    output.mkdir(parents=True)
    fields = None
    with (output / 'local_flows.csv').open('x', newline='', encoding='utf-8') as target:
        writer = None
        for entry in entries:
            with Path(entry['local_csv_path']).open(newline='', encoding='utf-8-sig') as source:
                reader = csv.DictReader(source)
                this_fields = reader.fieldnames
                if not this_fields or len(set(this_fields)) != len(this_fields) or any(x in this_fields for x in ('audit_capture_id', 'audit_original_row')):
                    raise ValueError('CSV has no header, duplicate fields or reserved audit fields')
                if fields is None:
                    fields = this_fields
                    writer = csv.DictWriter(target, fieldnames=fields + ['audit_capture_id', 'audit_original_row'])
                    writer.writeheader()
                elif fields != this_fields:
                    raise ValueError('CSV headers and column order must match exactly')
                count = 0
                for count, row in enumerate(reader, start=1):
                    if None in row or any(value is None for value in row.values()):
                        raise ValueError('CSV contains missing or excess fields')
                    writer.writerow({**row, 'audit_capture_id': entry['capture_id'], 'audit_original_row': count + 1})
                if not count:
                    raise ValueError('empty extracted flow CSV')
                entry['flow_rows'] = count
    for entry in entries:
        if sha256(entry['pcap_path']) != entry['pcap_sha256'] or sha256(entry['local_csv_path']) != entry['local_csv_sha256']:
            raise ValueError('input changed while combining')
    manifest = {'captures': entries, 'combined_csv_sha256': sha256(output / 'local_flows.csv'),
                'note': 'Declarations and hashes do not verify that each extractor output came from its stated PCAP.'}
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', nargs=3, metavar=('ID', 'PCAP', 'CSV'), action='append', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    print(json.dumps(combine(args.capture, args.output), indent=2))


if __name__ == '__main__':
    main()
