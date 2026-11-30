import importlib.util
from pathlib import Path
import struct

import pytest


MODULE_PATH = Path(__file__).resolve().parents[1] / 'research' / 'diagnose_sll_to_ethernet.py'
spec = importlib.util.spec_from_file_location('diagnose_sll', MODULE_PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def capture(endian, magic, captured_extra=0):
    # Packet bytes are untrusted test data, not research data or evidence.
    global_header = magic + struct.pack(endian + 'HHiiii', 2, 4, 0, 0, 65535, 113)
    sll = struct.pack('!HHH8sH', 4, 1, 6, b'12345678', 0x0800)
    payload = bytes(range(30))
    packet = sll + payload
    return global_header + struct.pack(endian + 'IIII', 123, 456, len(packet), len(packet) + captured_extra) + packet


@pytest.mark.parametrize('endian,magic', [('<', b'\xd4\xc3\xb2\xa1'), ('>', b'\xa1\xb2\xc3\xd4')])
def test_converts_payload_and_timestamps_without_replacing_source(tmp_path, endian, magic):
    src, out = tmp_path / 'input.pcap', tmp_path / 'derived.pcap'
    original = capture(endian, magic)
    src.write_bytes(original)
    result = module.convert(src, out)
    raw = out.read_bytes()
    assert src.read_bytes() == original
    assert result['records'] == 1 and result['protocols'] == {'0x0800': 1}
    assert struct.unpack(endian + 'I', raw[20:24])[0] == 1
    sec, fraction, caplen, wirelen = struct.unpack(endian + 'IIII', raw[24:40])
    assert (sec, fraction, caplen, wirelen) == (123, 456, 44, 44)
    assert raw[40:52] == b'\0' * 12
    assert raw[52:54] == b'\x08\x00' and raw[54:] == bytes(range(30))
    with pytest.raises(FileExistsError):
        module.convert(src, out)
    assert src.read_bytes() == original


def test_rejects_truncated_capture_and_deletes_incomplete_copy(tmp_path):
    src, out = tmp_path / 'truncated.pcap', tmp_path / 'derived.pcap'
    original = capture('<', b'\xd4\xc3\xb2\xa1', captured_extra=20)
    src.write_bytes(original)
    with pytest.raises(ValueError, match='invalid record lengths'):
        module.convert(src, out)
    assert src.read_bytes() == original
    assert not out.exists()
