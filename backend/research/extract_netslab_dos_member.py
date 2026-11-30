#!/usr/bin/env python3
"""Extract indexed range downloads from the authors' NetsLab DoS archive.

The range and central-directory CRC provide transfer checks, not verification
of the published whole-archive MD5, scenario labels, or independent sessions.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

ARCHIVE_URL = 'https://zenodo.org/records/18923275/files/DoS.zip?download=1'
ARCHIVE_SIZE = 3465315751
ARCHIVE_MD5 = '820fe83843ada0ce75360aa2df8ec586'
MEMBERS = {
    'tcp': {'start': 1251565140, 'end': 1278692457,
            'name': 'DoS/Network_Layer/tcp.pcap', 'compressed': 27127214,
            'size': 102312078, 'crc32': '1f3f8ef9'},
    'syn_nping': {'start': 1200360532, 'end': 1251565139,
                  'name': 'DoS/Network_Layer/syn_nping.pcap', 'compressed': 51204498,
                  'size': 294387521, 'crc32': '831df4c4'},
}


def extract(member, source, out_dir):
    info = MEMBERS[member]
    out_dir.mkdir(parents=True, exist_ok=True)
    output = out_dir / ('dos_' + member + '.pcap')
    pending = out_dir / ('dos_' + member + '.pcap.incomplete')
    manifest = out_dir / ('dos_' + member + '_provenance.json')
    if any(p.exists() for p in (output, pending, manifest)):
        raise FileExistsError('Refusing to overwrite existing capture, manifest, or incomplete output')
    if source.stat().st_size != info['end'] - info['start'] + 1:
        raise ValueError('Range length does not match the indexed archive member')
    capture_hash, range_hash = hashlib.sha256(), hashlib.sha256()
    with source.open('rb') as inp:
        while chunk := inp.read(1024 * 1024):
            range_hash.update(chunk)
    crc, count = 0, 0
    try:
        with source.open('rb') as inp, pending.open('xb') as out:
            header = inp.read(30)
            if len(header) != 30:
                raise ValueError('Incomplete ZIP local header')
            sig, _v, flags, method, _time, _date, _crc, _c, _u, nlen, elen = struct.unpack('<IHHHHHIIIHH', header)
            if sig != 0x04034B50 or flags & 1 or method != 8:
                raise ValueError('Unexpected ZIP local header, flags, or method')
            if inp.read(nlen).decode('utf-8') != info['name'] or len(inp.read(elen)) != elen:
                raise ValueError('Unexpected member name or truncated extra fields')
            remaining = info['compressed']
            stream = zlib.decompressobj(-15)
            while remaining:
                chunk = inp.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError('Truncated compressed data')
                remaining -= len(chunk)
                data = stream.decompress(chunk)
                count += len(data)
                if count > info['size']:
                    raise ValueError('Member exceeds indexed uncompressed size')
                out.write(data)
                capture_hash.update(data)
                crc = zlib.crc32(data, crc)
            data = stream.flush()
            out.write(data)
            capture_hash.update(data)
            crc = zlib.crc32(data, crc)
            count += len(data)
            if not stream.eof or stream.unused_data or count != info['size'] or f'{crc:08x}' != info['crc32']:
                raise ValueError('Member compressed boundary, size, or CRC differs from index')
        result = {
            'archive_url': ARCHIVE_URL, 'archive_size_bytes': ARCHIVE_SIZE,
            'archive_published_md5_not_checked_for_range': ARCHIVE_MD5,
            'member': info['name'], 'member_byte_range_inclusive': [info['start'], info['end']],
            'downloaded_range_sha256': range_hash.hexdigest(),
            'member_uncompressed_bytes': count, 'member_crc32_from_central_directory': info['crc32'],
            'member_local_sha256': capture_hash.hexdigest(),
            'limitations': 'ZIP-member CRC checks accidental transfer errors only; whole-archive MD5, flow labels, session independence, and extractor compatibility are not verified.'
        }
        pending.replace(output)
        manifest.write_text(json.dumps(result, indent=2) + '\n')
        return result
    except Exception:
        pending.unlink(missing_ok=True)
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('member', choices=MEMBERS)
    p.add_argument('range_file', type=Path)
    p.add_argument('output_directory', type=Path)
    args = p.parse_args()
    print(json.dumps(extract(args.member, args.range_file, args.output_directory), indent=2))


if __name__ == '__main__':
    main()
