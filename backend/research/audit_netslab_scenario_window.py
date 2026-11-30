#!/usr/bin/env python3
"""Compare paired official NetsLab web-XSS radio and PCAP time windows.

This audits scenario provenance only. Neither matching file names nor timing
establishes maliciousness of any packet or supplies a flow label.
"""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import struct
import zlib

CAPTURE_HASH = '1ab7562e44fd72c80a8850ae9e57512d95b9300f34d474b1a64fe1434ff0ddd5'
RADIO_NAME = 'Web/Lower_Layer/web_xss.txt'
RADIO_OFFSET = 93658
RADIO_COMPRESSED_SIZE = 9458
RADIO_SIZE = 88759
RADIO_CRC32 = 0xe27d68e4


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def radio_timestamps(archive):
    with archive.open('rb') as f:
        f.seek(RADIO_OFFSET)
        h = f.read(30)
        if len(h) != 30:
            raise ValueError('incomplete zip local header')
        signature, _, flags, method, _, _, _, _, _, n, e = struct.unpack('<4s5H3L2H', h)
        name = f.read(n).decode('utf-8')
        f.read(e)
        data = f.read(RADIO_COMPRESSED_SIZE)
    if signature != b'PK\x03\x04' or name != RADIO_NAME or method != 8 or flags & 1 or len(data) != RADIO_COMPRESSED_SIZE:
        raise ValueError('unexpected or incomplete radio ZIP member')
    d = zlib.decompressobj(-15)
    raw = d.decompress(data) + d.flush()
    if not d.eof or d.unused_data or len(raw) != RADIO_SIZE or zlib.crc32(raw) != RADIO_CRC32:
        raise ValueError('radio member fails length or CRC check')
    stamps = []
    for line in raw.splitlines():
        row = json.loads(line)
        t = row['timestamp']
        if isinstance(t, bool) or not isinstance(t, int):
            raise ValueError('radio timestamp is not integer milliseconds')
        stamps.append(t * 1000)
    if not stamps:
        raise ValueError('empty radio file')
    return stamps, hashlib.sha256(raw).hexdigest()


def capture_timestamps(capture):
    stamps = []
    with capture.open('rb') as f:
        header = f.read(24)
        if len(header) != 24 or header[:4] != b'\xd4\xc3\xb2\xa1':
            raise ValueError('expected little-endian microsecond PCAP')
        _, major, minor, _, _, snaplen, link = struct.unpack('<IHHIIII', header)
        if (major, minor, link) != (2, 4, 113):
            raise ValueError('expected PCAP 2.4 with Linux cooked v1 framing')
        while rec := f.read(16):
            if len(rec) != 16:
                raise ValueError('truncated record header')
            sec, usec, incl, orig = struct.unpack('<IIII', rec)
            if usec >= 1000000 or incl > snaplen or incl > orig:
                raise ValueError('invalid record length or timestamp')
            if len(f.read(incl)) != incl:
                raise ValueError('truncated record')
            stamps.append(sec * 1000000 + usec)
    if not stamps:
        raise ValueError('empty capture')
    return stamps


def iso(us):
    return dt.datetime.fromtimestamp(us / 1e6, dt.timezone.utc).isoformat()


def audit(archive, capture):
    sha = digest(capture)
    if sha != CAPTURE_HASH:
        raise ValueError('capture SHA-256 differs from locally acquired member')
    radio, radio_sha = radio_timestamps(archive)
    pcap = capture_timestamps(capture)
    return {
        'pcap_sha256': sha,
        'radio_sha256': radio_sha,
        'radio_member': RADIO_NAME,
        'radio_member_crc32_publisher_archive_index': f'{RADIO_CRC32:08x}',
        'pcap_records': len(pcap), 'radio_records': len(radio),
        'pcap_start_utc': iso(min(pcap)), 'pcap_end_utc': iso(max(pcap)),
        'radio_start_utc': iso(min(radio)), 'radio_end_utc': iso(max(radio)),
        'pcap_start_minus_radio_start_seconds': (min(pcap)-min(radio))/1e6,
        'pcap_end_minus_radio_end_seconds': (max(pcap)-max(radio))/1e6,
        'caveat': 'Matching scenario timing is provenance evidence only, not per-flow labels, attack windows, independent ground truth, or extractor validation. ZIP-member CRC is not a publisher cryptographic checksum; complete archive MD5 was not checked.',
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('archive', type=Path, help='Web.zip or sufficiently complete partial prefix')
    ap.add_argument('capture', type=Path)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    result = audit(args.archive, args.capture)
    with args.output.open('x') as f:
        json.dump(result, f, indent=2)
        f.write('\n')
    print(json.dumps(result, indent=2))

if __name__ == '__main__':
    main()
