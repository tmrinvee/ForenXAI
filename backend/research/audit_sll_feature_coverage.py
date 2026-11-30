#!/usr/bin/env python3
"""Inventory potentially usable outer-layer traffic in a Linux SLL v1 PCAP.

This is a conservative structural inventory, not an extraction, tunnel decoder,
ground-truth source, or evidence that CICFlowMeter processed a packet correctly.
It never changes the capture. GTP port matches are candidates, not proof of GTP.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct


MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
GTP_PORTS = {2123, 2152, 3386}


def audit(path: Path) -> dict:
    path = Path(path)
    sha = hashlib.sha256()
    categories, detail = Counter(), Counter()
    total = 0
    with path.open("rb") as f:
        def read(n):
            data = f.read(n)
            sha.update(data)
            return data

        head = read(24)
        if len(head) != 24 or head[:4] not in MAGICS:
            raise ValueError("Expected classic PCAP header")
        endian, fraction_limit = MAGICS[head[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHiIII", head[4:])
        if (major, minor, linktype) != (2, 4, 113) or snaplen < 16:
            raise ValueError("Expected classic PCAP 2.4 Linux SLL v1")
        while record := read(16):
            if len(record) != 16:
                raise ValueError("Incomplete packet header")
            sec, fraction, caplen, wirelen = struct.unpack(endian + "IIII", record)
            if fraction >= fraction_limit or caplen > snaplen or caplen > wirelen:
                raise ValueError("Invalid packet timestamp or lengths")
            data = read(caplen)
            if len(data) != caplen:
                raise ValueError("Incomplete packet body")
            total += 1
            if caplen < wirelen:
                categories["capture_truncated"] += 1
                continue
            if len(data) < 16:
                categories["malformed_sll"] += 1
                continue
            ethertype = int.from_bytes(data[14:16], "big")
            if ethertype != 0x0800:
                categories["non_ipv4"] += 1
                detail[f"ethertype_0x{ethertype:04x}"] += 1
                continue
            ip = data[16:]
            if len(ip) < 20 or ip[0] >> 4 != 4 or (ip[0] & 15) < 5:
                categories["malformed_ipv4"] += 1
                continue
            ihl = (ip[0] & 15) * 4
            iplen = int.from_bytes(ip[2:4], "big")
            if len(ip) < ihl or iplen < ihl or iplen > len(ip):
                categories["malformed_ipv4"] += 1
                continue
            proto = ip[9]
            detail[f"ipv4_protocol_{proto}"] += 1
            frag = int.from_bytes(ip[6:8], "big")
            if frag & 0x3fff:  # more-fragments flag or nonzero offset
                categories["fragmented_ipv4"] += 1
                continue
            payload = ip[ihl:iplen]
            if proto == 6:
                if len(payload) < 20 or (payload[12] >> 4) < 5 or (payload[12] >> 4) * 4 > len(payload):
                    categories["malformed_tcp"] += 1
                else:
                    categories["unfragmented_ipv4_tcp"] += 1
            elif proto == 17:
                if len(payload) < 8:
                    categories["malformed_udp"] += 1
                    continue
                source, dest, udp_len = struct.unpack("!HHH", payload[:6])
                if udp_len < 8 or udp_len > len(payload):
                    categories["malformed_udp"] += 1
                    continue
                categories["unfragmented_ipv4_udp"] += 1
                if source in GTP_PORTS or dest in GTP_PORTS:
                    detail["udp_gtp_port_candidate"] += 1
                # A header-consistent GTPv1-U G-PDU is still not a verified
                # tunnel or evidence of correct inner-packet extraction.
                if source == 2152 or dest == 2152:
                    gtp = payload[8:udp_len]
                    if (len(gtp) >= 8 and gtp[0] >> 5 == 1 and gtp[0] & 0x10
                            and gtp[1] == 255
                            and int.from_bytes(gtp[2:4], "big") == len(gtp) - 8):
                        detail["udp_2152_gtpv1_u_gpdu_header_consistent"] += 1
            else:
                categories["other_ipv4_transport"] += 1
                detail[f"unsupported_outer_ipv4_protocol_{proto}"] += 1
    assert sum(categories.values()) == total
    return {
        "source": str(path.resolve()), "source_sha256": sha.hexdigest(),
        "linktype": 113, "packet_records": total,
        "mutually_exclusive_categories": dict(sorted(categories.items())),
        "overlapping_details": dict(sorted(detail.items())),
        "limitations": ("Header structure only. UDP port candidates and header-consistent GTP are not verified tunnels; inner traffic is not decoded. "
                        "TCP/UDP counts do not validate CICFlowMeter parsing, flows, feature values, or labels. "
                        "IPv6, fragmentation, tunnels, SCTP and malformed or truncated packets need separate handling."),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--output", type=Path, help="optional JSON output; must not already exist")
    args = parser.parse_args()
    result = audit(args.capture)
    encoded = json.dumps(result, indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as f:
            f.write(encoded)
    print(encoded, end="")


if __name__ == "__main__":
    main()
