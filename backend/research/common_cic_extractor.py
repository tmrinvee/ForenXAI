#!/usr/bin/env python3
"""Freeze and run one candidate Java CICFlowMeter installation for research.

A lock records bytes, not correctness. Classic Ethernet PCAP input is required;
unsupported traffic is counted, not silently relabeled. This does not train a model.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
from pathlib import Path
import struct
import subprocess
import sys
from datetime import datetime, timezone

SOURCE_COMMIT = '98a5ebad0df579cc8b43eedd3421b3ae87699901'
ENTRYPOINT = 'cic.cs.unb.ca.ifm.Cmd'


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def inventory(root):
    """Inventory exact runtime contents, including symbolic links and targets."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f'not a directory: {root}')
    files = {}
    for path in sorted(root.rglob('*')):
        key = path.relative_to(root).as_posix()
        if path.is_symlink():
            target = path.resolve(strict=True)
            if not target.is_relative_to(root):
                raise ValueError(f'symlink escapes locked tree: {path}')
            files[key] = {'symlink': os.readlink(path)}
        elif path.is_file():
            files[key] = {'sha256': sha256(path), 'size': path.stat().st_size}
        elif not path.is_dir():
            raise ValueError(f'unsupported filesystem entry: {path}')
    if not files:
        raise ValueError(f'empty tree: {root}')
    return files


def host_info():
    return {'system': platform.system(), 'machine': platform.machine(),
            'release': platform.release(), 'version': platform.version()}


def build_lock(jre, jars, native, build_notes):
    jre = jre.resolve(strict=True)
    jars = jars.resolve(strict=True)
    native = native.resolve(strict=True)
    java = jre / 'bin' / ('java.exe' if platform.system() == 'Windows' else 'java')
    if not java.is_file() or not native.is_file():
        raise ValueError('Java runtime executable and native library must exist')
    expected_native = {'Darwin': 'libjnetpcap.dylib', 'Linux': 'libjnetpcap.so', 'Windows': 'jnetpcap.dll'}.get(platform.system())
    if native.name != expected_native:
        raise ValueError(f'native library must be named {expected_native}')
    jar_names = sorted(p.name for p in jars.glob('*.jar') if p.is_file())
    if 'CICFlowMeter-4.0.jar' not in jar_names or 'jnetpcap.jar' not in jar_names:
        raise ValueError('expected CICFlowMeter-4.0.jar and jnetpcap.jar')
    if not build_notes.strip():
        raise ValueError('build notes with source, patch and dependency provenance required')
    return {'format': 1, 'source_commit_claimed': SOURCE_COMMIT,
            'source_note': 'Source commit is a reported provenance assertion, not verified from binary.',
            'build_notes': build_notes, 'host': host_info(), 'jre_dir': str(jre),
            'jre_files': inventory(jre), 'jar_dir': str(jars), 'jar_files': inventory(jars),
            'native': str(native), 'native_sha256': sha256(native),
            'settings': {'entrypoint': ENTRYPOINT, 'timezone': 'UTC', 'locale': 'en_US',
                         'flow_timeout_us': 120000000, 'activity_timeout_us': 5000000,
                         'direction': 'bidirectional', 'network': 'IPv4'},
            'limitations': 'Experimental build. Hashes do not validate features, labels, or capture coverage.'}


def verify_lock(lock):
    if lock.get('format') != 1 or lock.get('host') != host_info():
        raise ValueError('lock format or host differs; use the exact locked environment')
    if lock.get('settings') != {'entrypoint': ENTRYPOINT, 'timezone': 'UTC', 'locale': 'en_US',
                                'flow_timeout_us': 120000000, 'activity_timeout_us': 5000000,
                                'direction': 'bidirectional', 'network': 'IPv4'}:
        raise ValueError('extractor settings differ')
    for path_key, files_key in [('jre_dir', 'jre_files'), ('jar_dir', 'jar_files')]:
        if inventory(Path(lock[path_key])) != lock[files_key]:
            raise ValueError(f'{path_key} bytes or file tree differ from lock')
    if sha256(Path(lock['native'])) != lock['native_sha256']:
        raise ValueError('native library differs from lock')


def audit_pcap(path):
    """Count frame categories from uncompressed classic Ethernet PCAP headers."""
    counts = {'packets': 0, 'truncated_packets': 0, 'ipv4_tcp_udp': 0,
              'ipv4_fragment': 0, 'ipv4_other': 0, 'non_ipv4': 0, 'malformed': 0}
    with path.open('rb') as f:
        hdr = f.read(24)
        if len(hdr) != 24:
            raise ValueError('incomplete PCAP global header')
        magic = hdr[:4]
        if magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
            raise ValueError('nanosecond PCAP has not been validated for this extractor')
        if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
            endian = '<'
        elif magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
            endian = '>'
        else:
            raise ValueError('only classic PCAP is accepted; PCAPNG and unknown formats are refused')
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + 'HHiIII', hdr[4:])
        if (major, minor) != (2, 4) or linktype != 1 or not snaplen:
            raise ValueError('only PCAP 2.4 Ethernet link type 1 is accepted')
        while True:
            rec = f.read(16)
            if not rec:
                break
            if len(rec) != 16:
                raise ValueError('incomplete packet header')
            _, _, incl, orig = struct.unpack(endian + 'IIII', rec)
            if incl > snaplen or incl > orig:
                raise ValueError('invalid packet length')
            packet = f.read(incl)
            if len(packet) != incl:
                raise ValueError('incomplete packet data')
            counts['packets'] += 1
            counts['truncated_packets'] += incl < orig
            if len(packet) < 14:
                counts['malformed'] += 1
                continue
            ethertype = int.from_bytes(packet[12:14], 'big')
            offset = 14
            while ethertype in (0x8100, 0x88a8, 0x9100):
                if len(packet) < offset + 4:
                    ethertype = None
                    break
                ethertype = int.from_bytes(packet[offset+2:offset+4], 'big')
                offset += 4
            if ethertype is None:
                counts['malformed'] += 1
                continue
            if ethertype != 0x0800:
                counts['non_ipv4'] += 1
                continue
            if (len(packet) < offset + 20 or packet[offset] >> 4 != 4
                    or packet[offset] & 15 < 5 or len(packet) < offset + (packet[offset] & 15) * 4):
                counts['malformed'] += 1
                continue
            ihl = (packet[offset] & 15) * 4
            ip_length = int.from_bytes(packet[offset+2:offset+4], 'big')
            if ip_length < ihl or len(packet) < offset + ip_length:
                counts['malformed'] += 1
                continue
            if int.from_bytes(packet[offset+6:offset+8], 'big') & 0x3fff:
                counts['ipv4_fragment'] += 1
                continue
            protocol = packet[offset+9]
            transport_length = ip_length - ihl
            if protocol == 6:
                if transport_length < 20 or packet[offset + ihl + 12] >> 4 < 5:
                    counts['malformed'] += 1
                elif (packet[offset + ihl + 12] >> 4) * 4 > transport_length:
                    counts['malformed'] += 1
                else:
                    counts['ipv4_tcp_udp'] += 1
            elif protocol == 17:
                if transport_length < 8:
                    counts['malformed'] += 1
                else:
                    udp_length = int.from_bytes(packet[offset + ihl + 4:offset + ihl + 6], 'big')
                    if udp_length < 8 or udp_length > transport_length:
                        counts['malformed'] += 1
                    else:
                        counts['ipv4_tcp_udp'] += 1
            else:
                counts['ipv4_other'] += 1
    return counts


def run(lock_path, capture, output, timeout):
    if timeout <= 0:
        raise ValueError('timeout must be positive')
    lock_path = lock_path.resolve(strict=True)
    lock = json.loads(lock_path.read_text())
    verify_lock(lock)
    capture = capture.resolve(strict=True)
    before = sha256(capture)
    packet_audit = audit_pcap(capture)
    disallowed = {name: packet_audit[name] for name in
                  ('truncated_packets', 'malformed', 'ipv4_fragment', 'ipv4_other', 'non_ipv4')
                  if packet_audit[name]}
    if disallowed:
        raise ValueError('capture contains truncated or unsupported packet types; review before extraction: '
                         + json.dumps(disallowed, sort_keys=True))
    output = output.resolve()
    if output == capture or capture.is_relative_to(output):
        raise ValueError('output cannot contain the source capture')
    output.mkdir(parents=True, exist_ok=False)
    flows = output / 'flows'
    flows.mkdir()
    java = Path(lock['jre_dir']) / 'bin' / ('java.exe' if platform.system() == 'Windows' else 'java')
    native_dir = str(Path(lock['native']).parent)
    cmd = [str(java), '-Duser.timezone=UTC', '-Duser.language=en', '-Duser.country=US',
           '-Djava.library.path=' + native_dir, '-cp', str(Path(lock['jar_dir']) / '*'),
           ENTRYPOINT, str(capture), str(flows)]
    env = {key: os.environ[key] for key in ('PATH', 'HOME', 'USER', 'TMPDIR', 'SystemRoot', 'TEMP', 'TMP') if key in os.environ}
    env.update({'TZ': 'UTC'})
    record = {'input': str(capture), 'input_sha256_before': before, 'lock_sha256': sha256(lock_path),
              'runner_sha256': sha256(Path(__file__).resolve()),
              'packet_audit': packet_audit, 'command': cmd, 'started_utc': datetime.now(timezone.utc).isoformat(),
              'warning': 'Experimental candidate, not validated model input or ground truth.'}
    (output / 'started.json').write_text(json.dumps(record, indent=2) + '\n')
    try:
        with (output / 'stdout.log').open('wb') as stdout, (output / 'stderr.log').open('wb') as stderr:
            proc = subprocess.run(cmd, stdout=stdout, stderr=stderr, env=env, timeout=timeout, check=False)
        record['exit_code'] = proc.returncode
    except subprocess.TimeoutExpired:
        record['error'] = 'timeout'
    except OSError as exc:
        record['error'] = str(exc)
    try:
        verify_lock(lock)
        record['artifacts_unchanged'] = True
    except (OSError, ValueError, KeyError) as exc:
        record['artifacts_unchanged'] = False
        record['artifact_error'] = str(exc)
    record['lock_sha256_after'] = sha256(lock_path)
    record['runner_sha256_after'] = sha256(Path(__file__).resolve())
    record['input_sha256_after'] = sha256(capture)
    record['input_unchanged'] = record['input_sha256_after'] == before
    csvs = sorted(flows.glob('*.csv'))
    record['outputs'] = []
    for file in csvs:
        with file.open(newline='', encoding='utf-8-sig') as handle:
            reader = csv.reader(handle)
            header = next(reader, [])
            protocol_indices = [i for i, name in enumerate(header) if name.strip() == 'Protocol']
            count_names = ('Total Fwd Packet', 'Total Bwd packets')
            count_indices = [[i for i, name in enumerate(header) if name.strip() == column] for column in count_names]
            rows = 0
            packet_count_sum = 0
            invalid_packet_count_rows = 0
            invalid_protocol_rows = 0
            malformed_rows = 0
            for row in reader:
                rows += 1
                if len(row) != len(header):
                    malformed_rows += 1
                if any(len(indices) != 1 or indices[0] >= len(row) for indices in count_indices):
                    invalid_packet_count_rows += 1
                else:
                    values = [row[indices[0]].strip() for indices in count_indices]
                    if any(not value.isascii() or not value.isdigit() for value in values):
                        invalid_packet_count_rows += 1
                    else:
                        packet_count_sum += sum(map(int, values))
                if len(protocol_indices) != 1 or protocol_indices[0] >= len(row):
                    invalid_protocol_rows += 1
                elif row[protocol_indices[0]].strip() not in ('6', '17'):
                    invalid_protocol_rows += 1
        record['outputs'].append({'path': str(file.relative_to(output)), 'sha256': sha256(file),
                                  'rows': rows, 'columns': len(header), 'header': header,
                                  'flow_packet_count_sum': packet_count_sum,
                                  'invalid_packet_count_rows': invalid_packet_count_rows,
                                  'invalid_protocol_rows': invalid_protocol_rows,
                                  'malformed_rows': malformed_rows, 'protocol_column_count': len(protocol_indices)})
    record['success'] = (record.get('exit_code') == 0 and record['input_unchanged'] and record['artifacts_unchanged'] and record['lock_sha256_after'] == record['lock_sha256']
                         and record['runner_sha256_after'] == record['runner_sha256'] and len(csvs) == 1
                         and record['outputs'][0]['rows'] > 0 and record['outputs'][0]['columns'] >= 80
                         and record['outputs'][0]['protocol_column_count'] == 1
                         and record['outputs'][0]['invalid_protocol_rows'] == 0
                         and record['outputs'][0]['invalid_packet_count_rows'] == 0
                         and record['outputs'][0]['flow_packet_count_sum'] == packet_audit['ipv4_tcp_udp']
                         and record['outputs'][0]['malformed_rows'] == 0)
    record['completed_utc'] = datetime.now(timezone.utc).isoformat()
    (output / 'result.json').write_text(json.dumps(record, indent=2) + '\n')
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    freeze = sub.add_parser('freeze')
    freeze.add_argument('--jre', required=True, type=Path)
    freeze.add_argument('--jars', required=True, type=Path)
    freeze.add_argument('--native', required=True, type=Path)
    freeze.add_argument('--build-notes', required=True)
    freeze.add_argument('--lock', required=True, type=Path)
    extract = sub.add_parser('run')
    extract.add_argument('--lock', required=True, type=Path)
    extract.add_argument('--capture', required=True, type=Path)
    extract.add_argument('--output', required=True, type=Path)
    extract.add_argument('--timeout', type=int, default=3600)
    args = parser.parse_args()
    try:
        if args.operation == 'freeze':
            result = build_lock(args.jre, args.jars, args.native, args.build_notes)
            with args.lock.open('x') as handle:
                json.dump(result, handle, indent=2)
                handle.write('\n')
            print(f'Lock written to {args.lock}; validation remains outstanding.')
        else:
            result = run(args.lock, args.capture, args.output, args.timeout)
            print(json.dumps(result, indent=2))
            return 0 if result['success'] else 1
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f'Refused: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
