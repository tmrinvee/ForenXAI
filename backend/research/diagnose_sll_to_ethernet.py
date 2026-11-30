#!/usr/bin/env python3
"""Create and audit an Ethernet-framed *diagnostic* copy of a classic SLL PCAP.

Ethernet addresses are invented as all-zero bytes; this is not original
forensic evidence and must not be used to infer MAC, interface, or direction.
This does not validate downstream features or assign labels. It leaves its
source untouched and refuses pcapng, SLL2, truncated packets and records,
and output overwrite. Every record's timestamp and SLL payload are preserved.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

MAGICS = {b'\xd4\xc3\xb2\xa1': ('<', 'microsecond'), b'\xa1\xb2\xc3\xd4': ('>', 'microsecond'),
          b'\x4d\x3c\xb2\xa1': ('<', 'nanosecond'), b'\xa1\xb2\x3c\x4d': ('>', 'nanosecond')}


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def convert(source, output):
    source, output = source.resolve(), output.resolve()
    if source == output:
        raise ValueError('source and output must differ')
    source_hash = sha256(source)
    payload_hash = hashlib.sha256()
    counts = Counter()
    truncated = 0
    with source.open('rb') as src:
        header = src.read(24)
        if len(header) != 24 or header[:4] not in MAGICS:
            raise ValueError('expected classic pcap header')
        endian, precision = MAGICS[header[:4]]
        major, minor, zone, sig, snaplen, linktype = struct.unpack(endian + 'HHiiii', header[4:])
        if (major, minor) != (2, 4) or linktype != 113 or snaplen < 16:
            raise ValueError('expected PCAP 2.4 with Linux cooked v1 linktype 113')
        out_header = header[:16] + struct.pack(endian + 'II', snaplen - 2, 1)
        # Atomic creation: leave a previously existing output intact.
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open('xb') as dst:
            try:
                dst.write(out_header)
                record_number = 0
                while True:
                    rec = src.read(16)
                    if not rec:
                        break
                    if len(rec) != 16:
                        raise ValueError('truncated record header')
                    sec, frac, incl, orig = struct.unpack(endian + 'IIII', rec)
                    if incl < 16 or orig != incl or incl > snaplen:
                        raise ValueError(f'invalid record lengths at record {record_number + 1}')
                    packet = src.read(incl)
                    if len(packet) != incl:
                        raise ValueError(f'truncated record body at record {record_number + 1}')
                    if frac >= (1000000 if precision == 'microsecond' else 1000000000):
                        raise ValueError(f'invalid timestamp at record {record_number + 1}')
                    proto = struct.unpack('!H', packet[14:16])[0]
                    if proto < 0x0600:
                        raise ValueError(f'unsupported non-Ethernet-II protocol at record {record_number + 1}')
                    counts[f'0x{proto:04x}'] += 1
                    truncated += incl < orig
                    # Length-prefix and timestamp bind the payload digest to each record.
                    payload_hash.update(struct.pack('>IIII', sec, frac, len(packet) - 16, orig - 16))
                    payload_hash.update(packet[14:16])
                    payload_hash.update(packet[16:])
                    dst.write(struct.pack(endian + 'IIII', sec, frac, incl - 2, orig - 2))
                    dst.write(b'\0' * 12 + packet[14:16] + packet[16:])
                    record_number += 1
            except BaseException:
                dst.close()
                output.unlink(missing_ok=True)
                raise
    if sha256(source) != source_hash:
        output.unlink(missing_ok=True)
        raise ValueError('source changed during conversion')
    # Read the derived PCAP independently and hash timestamp and non-Ethernet payload.
    check = hashlib.sha256()
    verified = 0
    with output.open('rb') as stream:
        stream.read(24)
        while rec := stream.read(16):
            if len(rec) != 16:
                raise ValueError('derived record header incomplete')
            sec, frac, incl, orig = struct.unpack(endian + 'IIII', rec)
            packet = stream.read(incl)
            if len(packet) != incl or incl < 14 or packet[:12] != b'\0' * 12:
                raise ValueError('derived record malformed')
            check.update(struct.pack('>IIII', sec, frac, incl - 14, orig - 14))
            check.update(packet[12:14])
            check.update(packet[14:])
            verified += 1
    if verified != record_number or check.digest() != payload_hash.digest():
        raise ValueError('derived payload or timestamp verification failed')
    return {'purpose': 'diagnostic only; synthetic Ethernet addresses, not evidence or validated features',
            'source': str(source), 'source_sha256_before_and_after': source_hash,
            'derived': str(output), 'derived_sha256': sha256(output),
            'source_linktype': 113, 'derived_linktype': 1, 'timestamp_precision': precision,
            'records': record_number, 'snaplen': snaplen, 'source_truncated_records': truncated,
            'protocols': dict(sorted(counts.items())), 'payload_and_timestamp_digest_sha256': check.hexdigest(),
            'validation': 'Byte equality across source and derived network-layer payloads and timestamps; not ground truth or extractor parity.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('derived', type=Path)
    args = parser.parse_args()
    print(json.dumps(convert(args.source, args.derived), indent=2))


if __name__ == '__main__':
    main()
