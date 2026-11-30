"""Count packet records and IPv4 protocol numbers in a classic Linux SLL PCAP.

This structural check does not independently validate traffic labels, parse
encapsulated protocols, or prove which packets an extractor should handle.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct


def audit(path):
    digest = hashlib.sha256()
    counts = Counter()
    ipv4_fragments = 0
    with path.open("rb") as f:
        header = f.read(24)
        if len(header) != 24 or header[:4] not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            raise ValueError("Expected little-endian classic micro/nanosecond PCAP")
        digest.update(header)
        _, major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack("<IHHIIII", header)
        if (major, minor, linktype) != (2, 4, 113):
            raise ValueError("Expected classic PCAP 2.4 Linux cooked v1 (DLT 113)")
        total = 0
        while record := f.read(16):
            if len(record) != 16:
                raise ValueError("Truncated PCAP packet header")
            digest.update(record)
            _, _, included, wire = struct.unpack("<IIII", record)
            if included > snaplen or included > wire:
                raise ValueError("Invalid captured/wire packet length")
            data = f.read(included)
            digest.update(data)
            if len(data) != included:
                raise ValueError("Truncated PCAP packet record")
            total += 1
            if len(data) < 16:
                counts["short_sll_header"] += 1
                continue
            ethertype = int.from_bytes(data[14:16], "big")
            if ethertype != 0x0800:
                counts[f"other_ethertype_0x{ethertype:04x}"] += 1
                continue
            ip = data[16:]
            if len(ip) < 20 or ip[0] >> 4 != 4 or (ip[0] & 15) < 5:
                counts["invalid_or_short_ipv4_header"] += 1
                continue
            ihl = (ip[0] & 15) * 4
            if len(ip) < ihl:
                counts["invalid_or_short_ipv4_header"] += 1
                continue
            proto = ip[9]
            counts[f"ipv4_protocol_{proto}"] += 1
            frag = int.from_bytes(ip[6:8], "big")
            if frag & 0x3FFF:
                ipv4_fragments += 1
    return {"capture": str(path), "sha256": digest.hexdigest(), "format": "classic pcap 2.4, Linux cooked v1", "snaplen": snaplen,
            "packet_records": total, "structural_counts": dict(sorted(counts.items())),
            "ipv4_fragmented_records": ipv4_fragments,
            "limitations": "Structural protocol counts only; no label correctness, flow identity, inner tunnel decoding, or extractor coverage validated."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.capture)
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
