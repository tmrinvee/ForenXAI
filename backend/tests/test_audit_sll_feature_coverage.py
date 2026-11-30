import hashlib
import struct

import pytest

from research.audit_sll_feature_coverage import audit


def sll(ethertype, payload):
    return bytes(14) + struct.pack("!H", ethertype) + payload


def ip(proto, payload, frag=0, declared=None):
    length = 20 + len(payload) if declared is None else declared
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, length, 0, frag, 64, proto, 0,
                       b"\x01\x02\x03\x04", b"\x05\x06\x07\x08") + payload


def tcp():
    return bytes(12) + b"\x50" + bytes(7)


def udp(src=12345, dst=443):
    return struct.pack("!HHHH", src, dst, 8, 0)


def write_capture(path, packets, endian="<"):
    magic = b"\xd4\xc3\xb2\xa1" if endian == "<" else b"\xa1\xb2\xc3\xd4"
    header = magic + struct.pack(endian + "HHiIII", 2, 4, 0, 0, 65535, 113)
    with path.open("wb") as f:
        f.write(header)
        for data, extra in packets:
            f.write(struct.pack(endian + "IIII", 1, 2, len(data), len(data) + extra))
            f.write(data)


@pytest.mark.parametrize("endian", ["<", ">"])
def test_structural_counts_are_exclusive_and_source_unchanged(tmp_path, endian):
    path = tmp_path / "sample.pcap"
    packets = [
        (sll(0x0800, ip(6, tcp())), 0),
        (sll(0x0800, ip(17, udp(dst=2152))), 0),
        (sll(0x0800, ip(17, udp())), 0),
        (sll(0x0800, ip(132, bytes(12))), 0),
        (sll(0x0800, ip(17, udp(), frag=0x2000)), 0),
        (sll(0x0800, ip(6, b"short")), 0),
        (sll(0x0800, ip(17, b"short")), 0),
        (sll(0x0800, ip(6, tcp(), declared=100)), 0),
        (sll(0x86dd, bytes(40)), 0),
        (sll(0x0800, ip(6, tcp())), 10),
        (bytes(12), 0),
    ]
    write_capture(path, packets, endian)
    original = hashlib.sha256(path.read_bytes()).hexdigest()
    result = audit(path)
    assert result["source_sha256"] == original == hashlib.sha256(path.read_bytes()).hexdigest()
    assert result["packet_records"] == 11
    counts = result["mutually_exclusive_categories"]
    assert sum(counts.values()) == 11
    assert counts == {"capture_truncated": 1, "fragmented_ipv4": 1, "malformed_ipv4": 1,
                      "malformed_sll": 1, "malformed_tcp": 1, "malformed_udp": 1,
                      "non_ipv4": 1, "other_ipv4_transport": 1,
                      "unfragmented_ipv4_tcp": 1, "unfragmented_ipv4_udp": 2}
    assert result["overlapping_details"]["udp_gtp_port_candidate"] == 1
    assert result["overlapping_details"]["unsupported_outer_ipv4_protocol_132"] == 1


def test_rejects_incomplete_record(tmp_path):
    path = tmp_path / "bad.pcap"
    write_capture(path, [(sll(0x0800, ip(6, tcp())), 0)])
    path.write_bytes(path.read_bytes()[:-1])
    with pytest.raises(ValueError, match="Incomplete packet body"):
        audit(path)


def test_gtp_header_is_checked_not_just_port(tmp_path):
    path = tmp_path / "gtp.pcap"
    gpdu = b"\x30\xff\x00\x04" + bytes(4) + b"data"
    udp_with_gtp = struct.pack("!HHHH", 12345, 2152, 8 + len(gpdu), 0) + gpdu
    invalid_gtp = udp_with_gtp[:-1] + b"x"
    invalid_gtp = invalid_gtp[:10] + b"\x00\x05" + invalid_gtp[12:]
    write_capture(path, [(sll(0x0800, ip(17, udp_with_gtp)), 0),
                         (sll(0x0800, ip(17, invalid_gtp)), 0)])
    detail = audit(path)["overlapping_details"]
    assert detail["udp_gtp_port_candidate"] == 2
    assert detail["udp_2152_gtpv1_u_gpdu_header_consistent"] == 1
